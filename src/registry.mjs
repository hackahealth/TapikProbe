import { DatabaseSync } from 'node:sqlite';
import { closeSync, lstatSync, mkdirSync, openSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { createHash, randomBytes, randomUUID } from 'node:crypto';

const hash = value => createHash('sha256').update(value).digest('hex');
const secret = () => randomBytes(32).toString('base64url');
const view = ({id,label,enrolledAt}) => ({id,label,enrolledAt});
const limit = 100;

// A fresh file is created privately on POSIX. On Windows the containing
// directory must have an appropriately restrictive ACL (see README).
function prepareFile(file) {
  if (file === ':memory:') return file;
  if (typeof file !== 'string' || !file.trim()) throw new Error('Invalid registry file');
  const path = resolve(file);
  const parent = dirname(path);
  mkdirSync(parent, {recursive:true, mode:0o700});
  const parentStat = lstatSync(parent);
  if (!parentStat.isDirectory() || parentStat.isSymbolicLink()) throw new Error('Registry parent must be a regular directory');
  if (process.platform !== 'win32' &&
      ((parentStat.mode & 0o077) || parentStat.uid !== process.getuid())) {
    throw new Error('Registry parent must be private and owned by the Hub user');
  }
  try { closeSync(openSync(path, 'wx', 0o600)); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.isSymbolicLink()) throw new Error('Registry must be a regular file');
  if (process.platform !== 'win32' &&
      ((stat.mode & 0o077) || stat.uid !== process.getuid() || stat.nlink !== 1)) {
    throw new Error('Registry must not be readable or writable by other users and must have one link');
  }
  return path;
}

export function createRegistry({file = ':memory:', now = Date.now} = {}) {
  const db = new DatabaseSync(prepareFile(file));
  const transaction = fn => {
    db.exec('BEGIN IMMEDIATE');
    try { const result = fn(); db.exec('COMMIT'); return result; }
    catch (error) { try { db.exec('ROLLBACK'); } catch {} throw error; }
  };
  try {
    db.exec('PRAGMA busy_timeout=2000; PRAGMA synchronous=FULL;');
    transaction(()=>{
      const version = db.prepare('PRAGMA user_version').get().user_version;
      if (version === 0) {
        db.exec(`CREATE TABLE invitations (tokenHash TEXT PRIMARY KEY, label TEXT NOT NULL, expiresAt INTEGER NOT NULL);
                 CREATE TABLE devices (id TEXT PRIMARY KEY, label TEXT NOT NULL, enrolledAt INTEGER NOT NULL, tokenHash TEXT NOT NULL UNIQUE);
                 PRAGMA user_version=1;`);
      } else if (version !== 1) throw new Error('Unsupported registry schema');
      // Fail at startup if a database with a known version has missing tables.
      db.prepare('SELECT tokenHash, label, expiresAt FROM invitations LIMIT 0');
      db.prepare('SELECT id, label, enrolledAt, tokenHash FROM devices LIMIT 0');
    });
  } catch (error) { db.close(); throw error; }
  const count = table => db.prepare(`SELECT count(*) AS n FROM ${table}`).get().n;
  return {
    invite(label) {
      return transaction(()=>{
        db.prepare('DELETE FROM invitations WHERE expiresAt <= ?').run(now());
        if (count('invitations') >= limit || count('devices') >= limit) return {status:409,error:'capacity'};
        const invitation=secret(), expiresAt=now()+600000;
        db.prepare('INSERT INTO invitations VALUES (?, ?, ?)').run(hash(invitation),label,expiresAt);
        return {status:201,body:{invitation,expiresAt}};
      });
    },
    enroll(token) {
      return transaction(()=>{
        const key=hash(token);
        const invite=db.prepare('SELECT label, expiresAt FROM invitations WHERE tokenHash=?').get(key);
        if (!invite || invite.expiresAt <= now()) {
          db.prepare('DELETE FROM invitations WHERE tokenHash=?').run(key);
          return {status:401,error:'unauthorized'};
        }
        if (count('devices') >= limit) return {status:409,error:'capacity'};
        const deviceToken=secret(), device={id:randomUUID(),label:invite.label,enrolledAt:now()};
        db.prepare('INSERT INTO devices VALUES (?, ?, ?, ?)').run(device.id,device.label,device.enrolledAt,hash(deviceToken));
        db.prepare('DELETE FROM invitations WHERE tokenHash=?').run(key);
        return {status:201,body:{device,deviceToken}};
      });
    },
    list() { return db.prepare('SELECT id,label,enrolledAt FROM devices ORDER BY enrolledAt,id').all().map(view); },
    self(token) {
      if (!token) return undefined;
      const record=db.prepare('SELECT id,label,enrolledAt FROM devices WHERE tokenHash=?').get(hash(token));
      return record && view(record);
    },
    rotate(token) {
      if (!token) return {status:401,error:'unauthorized'};
      return transaction(()=>{
        const key=hash(token);
        const record=db.prepare('SELECT id,label,enrolledAt FROM devices WHERE tokenHash=?').get(key);
        if (!record) return {status:401,error:'unauthorized'};
        const deviceToken=secret();
        db.prepare('UPDATE devices SET tokenHash=? WHERE id=? AND tokenHash=?').run(hash(deviceToken),record.id,key);
        return {status:200,body:{device:view(record),deviceToken}};
      });
    },
    revoke(id) { return transaction(()=>db.prepare('DELETE FROM devices WHERE id=?').run(id).changes === 1); },
    close() { db.close(); }
  };
}
