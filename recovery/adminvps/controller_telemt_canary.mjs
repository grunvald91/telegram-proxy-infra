// Restricted synthetic exercise of the pinned application TelemtAdministrator.
// No direct network or database use; caller must supply exclusively the private
// canary's authenticated transport. Never expose a customer link or secret.
import {randomBytes} from 'node:crypto';

export async function exerciseSyntheticTelemt(admin,{now=Date.now,random=randomBytes}={}){
  const username='dns_'+random(12).toString('hex');
  const secret=random(16).toString('hex');
  if(!/^dns_[a-f0-9]{24}$/.test(username)||! /^[a-f0-9]{32}$/.test(secret))
    throw Error('Invalid synthetic material');
  const expiration=new Date(now()+120_000);
  // The caller must provide an otherwise empty isolated canary instance.
  if(await admin.get(username)!==null)throw Error('Synthetic identity already exists');
  let verified=false;
  try{
    if(!await admin.ensure(username,secret,expiration,false))
      throw Error('Synthetic create was not confirmed');
    const active=await admin.get(username);
    if(!active||active.username!==username||active.enabled!==true||
       active.in_runtime!==true||Date.parse(active.expiration_rfc3339)!==expiration.getTime())
      throw Error('Synthetic runtime/expiration unverified');
    verified=true;
  }finally{
    // Also try to revoke after timeout/ambiguous create. No known real user can
    // be selected by the caller; the random identity had to be initially absent.
    if(!await admin.disable(username))throw Error('Synthetic revoke unconfirmed');
    const after=await admin.get(username);
    if(after!==null&&(after.username!==username||after.enabled!==false))
      throw Error('Synthetic user still enabled');
  }
  if(!verified)throw Error('Synthetic activation not verified');
  return {synthetic_create:true,expiration_verified:true,synthetic_revoke:true,customer_publication:false};
}
