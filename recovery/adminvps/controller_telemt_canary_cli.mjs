// Runs only against ephemeral authenticated SSH Unix socket; app source is
// the exact reviewed Git pin checked out by Actions, not server files.
import {TelemtAdminClient} from '../../app-source/packages/web/src/telegram-proxy-provisioning.ts';
import {createTelemtUnixTransport} from '../../app-source/packages/web/src/telegram-proxy-unix-transport.ts';
import {exerciseSyntheticTelemt} from './controller_telemt_canary.mjs';
import {lstatSync} from 'node:fs';
const token=process.env.CANARY_TELEMT_TOKEN;
const socket=process.env.CANARY_TELEMT_SOCKET;
try {
  if(!/^[a-f0-9]{64}$/.test(token??'')||!socket||!lstatSync(socket).isSocket()||
     (lstatSync(socket).mode&0o077)!==0) throw Error('Private synthetic socket required');
  const transport=createTelemtUnixTransport(socket);
  const admin=new TelemtAdminClient('http://127.0.0.1:9096/', 'Bearer '+token, transport);
  // Exercise the negative auth gate with a non-secret wrong credential first.
  const denied=new TelemtAdminClient('http://127.0.0.1:9096/', 'Bearer '+ '0'.repeat(64),transport);
  let rejected=false;
  try { await denied.get('dns_'+'0'.repeat(24)); } catch { rejected=true; }
  if(!rejected) throw Error('Unauthenticated API was not rejected');
  const result=await exerciseSyntheticTelemt(admin);
  console.log(JSON.stringify({...result,wrong_authorization_rejected:true}));
}catch{
  console.error('REPLACEMENT_TELEMT_CONTROLLER_CANARY_FAILED');
  process.exitCode=2;
}
