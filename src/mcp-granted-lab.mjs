import {createReadOnlyMcp,readSelectedDevice} from './mcp-readonly.mjs';
import {createGrantPolicy} from './grant-policy.mjs';
import {createAuditLog} from './audit-lab.mjs';

const names=['list_devices','device_status'];
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const token=/^[A-Za-z0-9_-]{43,128}$/;

// Operator-owned local composition only. Never return the operator object to an HTTP client.
export function createGrantedMcpLab({selectedDeviceId,deviceToken,hubPort=8787,now=Date.now,auditClock=Date.now}={}) {
  if(typeof selectedDeviceId!=='string'||!uuid.test(selectedDeviceId)||
      typeof deviceToken!=='string'||!token.test(deviceToken)||
      !Number.isInteger(hubPort)||hubPort<1||hubPort>65535)throw new Error('Invalid selected local device');
  const policy=createGrantPolicy({now});
  const audit=createAuditLog({clock:auditClock});
  let epoch=0,stopped=false;
  const record=event=>audit.append(event);
  const grantGate={
    allows:(secret,tool)=>!stopped&&policy.authorize({secret,deviceId:selectedDeviceId,tool}),
    allowedTools:secret=>stopped?[]:names.filter(tool=>policy.authorize({secret,deviceId:selectedDeviceId,tool})),
    record
  };
  const server=createReadOnlyMcp({deviceToken,hubPort,selectedDeviceId,grantGate});
  function ownerRecord(event,outcome) {
    try{record({event,actor:'owner',outcome});return true;}catch{return false;}
  }
  async function issue(consent) {
    // Trusted caller has displayed/confirmed the exact consent. No HTTP path to this method.
    if(stopped||!consent||consent.approved!==true||consent.deviceId!==selectedDeviceId) {
      ownerRecord('consent_check','denied');throw new Error('Selected device and explicit operator approval required');
    }
    const startEpoch=epoch;
    const input={...consent,scopes:Array.isArray(consent.scopes)?[...consent.scopes]:consent.scopes};
    try {
      const current=await readSelectedDevice({deviceToken,hubPort,selectedDeviceId});
      if(!current||stopped||epoch!==startEpoch)throw new Error('Enrollment unavailable');
      const result=policy.issue(input);
      if(!ownerRecord('consent_check','accepted')) {
        policy.revoke(result.grant.grantId);throw new Error('Audit unavailable');
      }
      return result;
    } catch {ownerRecord('consent_check','failed');throw new Error('Grant not issued');}
  }
  // Security actions remain effective even when audit is full/unavailable.
  function revoke(grantId) {
    epoch++;
    const revoked=policy.revoke(grantId);
    return Object.freeze({revoked,audited:ownerRecord('revocation',revoked?'accepted':'denied')});
  }
  function revokeSelected() {
    epoch++;
    const revoked=policy.revokeDevice(selectedDeviceId);
    return Object.freeze({revoked,audited:ownerRecord('revocation','accepted')});
  }
  server.once('close',()=>{stopped=true;epoch++;policy.revokeDevice(selectedDeviceId);});
  return Object.freeze({server,operator:Object.freeze({issue,revoke,revokeSelected,
    auditSnapshot:()=>audit.snapshot(),auditCheckpoint:()=>audit.checkpoint()})});
}
