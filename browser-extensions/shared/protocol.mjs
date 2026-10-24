export const HOST="app.azrem.browser";
export const PANEL_PORT="azrem-key-panel-v1";
export const MAX_KEYS=2000;
const errors=new Set(["invalid_request","unsupported_version","invalid_credentials","client_not_authorized","profile_not_authorized","profile_not_active","vault_locked","busy","backend_unavailable","bridge_unavailable","bridge_disabled","response_too_large","transport_error","approval_required","request_expired","request_rejected","crypto_failed"]);
export const MAX_TEXT=24*1024;
export const ticket=s=>typeof s==="string"&&/^[a-f0-9]{64}$/.test(s);
export function validText(r){
  if(!exact(r,["profile_id","engine","action","origin","text","signature","recipients","identity","expected","require_pq"])||!profileId(r.profile_id)||!engineId(r.engine)||!["encrypt","encrypt_sign","sign","decrypt","verify"].includes(r.action)||!string(r.text,MAX_TEXT)||!r.text||!string(r.signature,MAX_TEXT)||!string(r.origin,2048)||!/^https?:\/\//.test(r.origin)||/[\u0000-\u001f\u007f]/.test(r.origin)||!Array.isArray(r.recipients)||r.recipients.length>32||!r.recipients.every(fingerprint)||![r.identity,r.expected].every(s=>s===""||fingerprint(s))||!bool(r.require_pq)||r.engine==="gnupg"&&r.require_pq)return false;
  const encrypt=["encrypt","encrypt_sign"].includes(r.action),privateKey=["sign","encrypt_sign"].includes(r.action)||r.engine==="rpgp"&&r.action==="decrypt";
  return encrypt===(r.recipients.length>0)&&privateKey===(r.identity!=="")&&(r.action==="verify")===(r.signature!=="")&&(["verify","decrypt"].includes(r.action)||r.expected==="");
}
const bytes=s=>typeof s==="string"?new TextEncoder().encode(s).length:Infinity;
const string=(s,n)=>typeof s==="string"&&bytes(s)<=n;
export const profileId=s=>typeof s==="string"&&(s==="default"||/^[0-9a-fA-F]{32}$/.test(s));
export const fingerprint=s=>typeof s==="string"&&/^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$/.test(s);
export const engineId=s=>s==="gnupg"||s==="rpgp";
const exact=(o,keys)=>o!==null&&typeof o==="object"&&!Array.isArray(o)&&Object.keys(o).every(k=>keys.includes(k));
const bool=s=>typeof s==="boolean";
export function validOperation(o){
  if(!o||typeof o.op!=="string")return false;
  if(["hello","status","list_profiles"].includes(o.op))return exact(o,["op"]);
  if(o.op==="propose_text")return exact(o,["op","request"])&&validText(o.request);
  if(["text_result","cancel_text"].includes(o.op))return exact(o,["op","ticket"])&&ticket(o.ticket);
  return o.op==="list_keys"&&exact(o,["op","profile_id","engine","offset","limit"])&&profileId(o.profile_id)&&engineId(o.engine)&&Number.isInteger(o.offset)&&o.offset>=0&&o.offset<=1_000_000&&Number.isInteger(o.limit)&&o.limit>=1&&o.limit<=100;
}
export function validPanelRequest(o){return exact(o,["kind","id","operation"])&&o.kind==="request"&&typeof o.id==="string"&&/^[a-zA-Z0-9._-]{1,64}$/.test(o.id)&&validOperation(o.operation);}
export function allowedSender(sender,runtime){const base=runtime.getURL("panel.html");return sender?.id===runtime.id&&(sender.url===base||sender.url?.startsWith(base+"?tab=")&&/^\d+$/.test(sender.url.slice((base+"?tab=").length)));}
function validKey(k){return exact(k,["fingerprint","label","algorithms","has_private_key","can_encrypt","can_sign","usable","revoked","expired"])&&fingerprint(k.fingerprint)&&string(k.label,1024)&&Array.isArray(k.algorithms)&&k.algorithms.length<=8&&k.algorithms.every(a=>string(a,96))&&["has_private_key","can_encrypt","can_sign","usable","revoked","expired"].every(p=>bool(k[p]));}
export function validateReply(reply,id,operation){
  if(!exact(reply,["api_version","request_id","ok","result","error"])||reply.api_version!==1||reply.request_id!==id||!bool(reply.ok))throw new Error("invalid_response");
  if(bytes(JSON.stringify(reply))>1_048_572)throw new Error("invalid_response");
  if(!reply.ok){if(reply.result!==undefined||!exact(reply.error,["code"])||!errors.has(reply.error.code))throw new Error("invalid_response");throw new Error(reply.error.code);}
  if(reply.error!==undefined||!reply.result)throw new Error("invalid_response");const r=reply.result;
  switch(operation.op){
    case"hello":if(!exact(r,["type","host","app_version","operations","max_request_bytes","max_response_bytes","private_operations"])||r.type!=="hello"||r.host!==HOST||!string(r.app_version,80)||!Array.isArray(r.operations)||r.operations.length>16||!["hello","status","list_profiles","list_keys"].every(v=>r.operations.includes(v))||!bool(r.private_operations)||!Number.isInteger(r.max_request_bytes)||r.max_request_bytes<1024||r.max_request_bytes>65536||!Number.isInteger(r.max_response_bytes)||r.max_response_bytes>1_048_572)throw new Error("invalid_response");break;
    case"status":if(!exact(r,["type","active_profile_id","catalog_authorized","locked"])||r.type!=="status"||r.active_profile_id!==null&&!profileId(r.active_profile_id)||!bool(r.catalog_authorized)||!bool(r.locked)||r.catalog_authorized&&(r.locked||r.active_profile_id===null))throw new Error("invalid_response");break;
    case"list_profiles":if(!exact(r,["type","active_profile_id","profiles"])||r.type!=="profiles"||!profileId(r.active_profile_id)||!Array.isArray(r.profiles)||r.profiles.length>64||!r.profiles.every(p=>exact(p,["id","name","active","available"])&&profileId(p.id)&&string(p.name,256)&&bool(p.active)&&bool(p.available))||new Set(r.profiles.map(p=>p.id)).size!==r.profiles.length||r.profiles.filter(p=>p.active).length!==1||!r.profiles.some(p=>p.active&&p.id===r.active_profile_id))throw new Error("invalid_response");break;
    case"list_keys":if(!exact(r,["type","profile_id","engine","total","offset","keys"])||r.type!=="keys"||r.profile_id!==operation.profile_id||r.engine!==operation.engine||r.offset!==operation.offset||!Number.isInteger(r.total)||r.total<0||r.total>1_000_000||!Array.isArray(r.keys)||r.keys.length>operation.limit||!r.keys.every(validKey)||new Set(r.keys.map(k=>k.fingerprint.toUpperCase())).size!==r.keys.length||r.keys.length>0&&r.total<r.offset+r.keys.length)throw new Error("invalid_response");break;
    case"propose_text":case"text_result":case"cancel_text":
      if(!exact(r,["type","ticket","state","text","signature","verified","signers","error"])||r.type!=="text_job"||!ticket(r.ticket)||operation.ticket&&operation.ticket!==r.ticket||!["awaiting_approval","running","done","failed","rejected","cancelled"].includes(r.state)||![r.text,r.signature].every(v=>v===null||string(v,262144))||r.verified!==null&&!bool(r.verified)||!Array.isArray(r.signers)||r.signers.length>32||!r.signers.every(fingerprint)||r.verified===true&&!r.signers.length||r.error!==null&&!errors.has(r.error)||r.state!=="done"&&([r.text,r.signature,r.verified].some(v=>v!==null)||r.signers.length)||r.error!==null&&[r.text,r.signature].some(v=>v!==null)||r.verified===false&&r.text!==null)throw new Error("invalid_response");break;
    default:throw new Error("invalid_response");
  }return r;
}
export const canReceive=k=>k.usable&&k.can_encrypt&&!k.revoked&&!k.expired;
export const canIdentify=k=>k.usable&&k.has_private_key&&(k.can_sign||k.can_encrypt)&&!k.revoked&&!k.expired;
export function selectionFor(value,profile,engine,keys){
  if(!value||value.profile_id!==profile||value.engine!==engine)return {identity:"",recipients:[]};
  const identity=fingerprint(value.identity)&&keys.some(k=>k.fingerprint===value.identity&&canIdentify(k))?value.identity:"";
  const recipients=Array.isArray(value.recipients)?[...new Set(value.recipients)].filter(f=>fingerprint(f)&&keys.some(k=>k.fingerprint===f&&canReceive(k))).slice(0,32):[];
  return {identity,recipients};
}
