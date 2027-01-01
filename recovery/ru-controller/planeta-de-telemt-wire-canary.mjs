// Review-only orchestration. No network, SSH, credentials, or live CLI in this module.
// A future separately reviewed driver must bind admin to an approved private Unix socket
// and probe to the fixed, bounded loopback relay on Planeta. Never accept caller-supplied
// endpoints or existing identities.
import {randomBytes} from 'node:crypto';
const FIXED=Object.freeze({
  nodeId:'rebuild-ru-planeta2027',planetaIp:'62.173.154.194',
  localHost:'127.0.0.1',localPort:19446,exitIp:'89.125.90.101',exitPort:9446,
  tlsDomain:'xapi.ozon.ru',dc:2,subscriberPublicationAllowed:false,
});
export const reviewTarget=FIXED;
const require=(ok,code)=>{if(!ok)throw Error(code);};
const same=(a,b)=>a&&Object.keys(a).length===Object.keys(b).length&&
  Object.keys(b).every(k=>a[k]===b[k]);
const isUser=(u,name,expiry)=>u&&u.username===name&&u.enabled===true&&
  u.in_runtime===true&&Date.parse(u.expiration_rfc3339)===expiry.getTime();

function accepted(r){
  require(r&&typeof r.ok==='boolean'&&r.mode==='faketls'&&r.dc===2&&
    typeof r.resPqNonceVerified==='boolean','WIRE_RESULT_INVALID');
  require(r.ok===r.resPqNonceVerified,'WIRE_RESULT_INCONSISTENT');
  return r.ok;
}
export async function exercisePlanetaDeTelemt(review,admin,probe,{clock=Date.now,entropy=randomBytes}={}){
  require(same(review,FIXED),'EXACT_PLANETA_REVIEW_REQUIRED');
  require(admin&&['get','ensure','disable'].every(k=>typeof admin[k]==='function')&&
    typeof probe==='function','PRIVATE_DRIVER_REQUIRED');
  const name='dns_'+entropy(12).toString('hex');
  const secret=entropy(16).toString('hex'), wrong=entropy(16).toString('hex');
  require(/^dns_[a-f0-9]{24}$/.test(name)&&/^[a-f0-9]{32}$/.test(secret)&&
    /^[a-f0-9]{32}$/.test(wrong)&&wrong!==secret,'FRESH_SYNTHETIC_MATERIAL_REQUIRED');
  const expiry=new Date(clock()+120000);
  const check=(key)=>probe(Object.freeze({
    host:FIXED.localHost,port:FIXED.localPort,tlsDomain:FIXED.tlsDomain,dc:FIXED.dc,
    connectTimeoutMs:2000,responseTimeoutMs:4000,secret:key,
  }));
  require(await admin.get(name)===null,'SYNTHETIC_COLLISION');
  require(!accepted(await check(wrong)),'WRONG_SECRET_ACCEPTED');
  let attempted=false,verified=false,revoked=false;
  try{
    // Mark before mutating, including timeout/ambiguous results. Never retry writes.
    attempted=true;
    require(await admin.ensure(name,secret,expiry,false)===true,'CREATE_UNCONFIRMED');
    require(isUser(await admin.get(name),name,expiry),'RUNTIME_IDENTITY_UNCONFIRMED');
    require(clock()<expiry.getTime(),'CANARY_EXPIRED');
    require(accepted(await check(secret)),'WIRE_RES_PQ_NOT_VERIFIED');
    verified=true;
  }finally{
    if(attempted){
      require(await admin.disable(name)===true,'REVOKE_UNCONFIRMED');
      const after=await admin.get(name);
      require(after===null||(after.username===name&&after.enabled===false),'REVOKE_UNCONFIRMED');
      revoked=true;
    }
  }
  require(verified&&revoked,'CANARY_UNVERIFIED');
  // New connection only. A negative probe is not proof of existing-session teardown.
  require(!accepted(await check(secret)),'REVOKED_FRESH_HANDSHAKE_ACCEPTED');
  return Object.freeze({syntheticCreate:true,exactExpiry:true,wireResPq:true,
    wrongSecretNoResPq:true,revokedApi:true,revokedFreshHandshakeNoResPq:true,
    subscriberPublication:false});
}
