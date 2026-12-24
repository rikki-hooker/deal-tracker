// Foreground-only manager for private fictional clusters; no network control endpoint or PID killing.
const fs=require('node:fs'),path=require('node:path'),net=require('node:net'),{spawnSync}=require('node:child_process');
const {load,stopped,withCluster,checkApp,appEnv,prerequisites}=require('../v064/local');
const {startStandalone}=require('../v063/server');
const {privateFile}=require('../v063/backup');
const {present,lockPath}=require('./guard');
const {rotate,replacePrivate}=require('./access');
const top=path.resolve(__dirname,'..'),sleep=ms=>new Promise(r=>setTimeout(r,ms));
const socketPath=root=>path.join(root,'manager.sock');
function source(rootArg){prerequisites();const a=load(rootArg);if(a.m.mode!=='source')throw Error('Fictional source required');if(Buffer.byteLength(socketPath(a.root))>100)throw Error('Control path too long');return a}
function socketCheck(root){const st=fs.lstatSync(socketPath(root));if(!st.isSocket()||st.uid!==process.getuid()||(st.mode&0o077)!==0)throw Error('Untrusted control socket')}
function exchange(a,command){return new Promise((resolve,reject)=>{
 socketCheck(a.root);const c=net.createConnection(socketPath(a.root));let out='';
 c.setTimeout(2500,()=>c.destroy(Error('Control timeout')));c.on('error',reject);c.on('connect',()=>c.write(command+'\n'));
 c.on('data',b=>{out+=b.toString();if(out.length>512)c.destroy(Error('Control reply too large'))});
 c.on('end',()=>{try{const data=JSON.parse(out);if(data.cluster!==a.m.id||!['running','stopping'].includes(data.state))throw Error('Wrong manager identity');resolve(data)}catch(e){reject(e)}})
})}
function freePort(port){return new Promise(resolve=>{const c=net.createConnection({host:'127.0.0.1',port});let done=false;const finish=v=>{if(done)return;done=true;c.destroy();resolve(v)};c.on('connect',()=>finish(false));c.on('error',e=>finish(e.code==='ECONNREFUSED'));c.setTimeout(1000,()=>finish(false))})}
async function fullyStopped(a){return !present(socketPath(a.root))&&!present(lockPath(a.root))&&stopped(a.root)&&await freePort(a.m.appPort)&&await freePort(a.m.dbPort)}
function backupStatus(root){
 const file=path.join(root,'last-verified-backup.json');if(!present(file)){console.log('Managed backup: no recorded verification.');return}
 const b=JSON.parse(privateFile(file,1024)),ms=Date.parse(b.verifiedAt);
 if(!Number.isFinite(ms)||ms>Date.now()+60000||typeof b.filename!=='string'||!/^fictional-[A-Za-z0-9-]+\.tracker$/.test(b.filename))throw Error('Invalid backup status record');
 console.log('Last managed backup verified (UTC): '+new Date(ms).toISOString());
 console.log(Date.now()-ms>86400000?'Backup reminder: more than 24 hours since recorded verification.':'Backup verification recorded within 24 hours. Local record only; file availability and off-device copies not checked.');
}
async function status(a){
 if(present(socketPath(a.root))){const r=await exchange(a,'status');console.log(r.state==='running'?'RUNNING — managed local fictional application.':'STOPPING — graceful shutdown in progress.')}
 else if(await fullyStopped(a))console.log('STOPPED — dedicated cluster stopped and both loopback ports free.');
 else{console.log('ATTENTION — unmanaged process, occupied port, active/interrupted operation or uncertain cluster status; no process changed.');process.exitCode=1}
 backupStatus(a.root);
}
async function start(a){
 if(present(socketPath(a.root)))throw Error('Existing control socket; use status, do not delete');
 let stopping=false,done;const wait=new Promise(r=>done=r);
 const requestStop=()=>{stopping=true;done()};
 process.on('SIGINT',requestStop);process.on('SIGTERM',requestStop);
 try{await withCluster(a.root,'source',async(root,m,s)=>{
  if(m.id!==a.m.id||present(socketPath(root)))throw Error('Wrong managed cluster or existing socket');
  if(stopping)return;
  await checkApp(root,m,s);if(stopping)return;
  const app=await startStandalone(appEnv(root,m,s));let listening=false,server;
  try{
   if(stopping)return;
   server=net.createServer(c=>{
    c.setTimeout(2000,()=>c.destroy());c.on('error',()=>{});let input='',handled=false;
    c.on('data',chunk=>{
     if(handled)return;input+=chunk.toString();
     if(input.length>64){c.destroy();return}
     if(!input.includes('\n'))return;
     handled=true;
     if(!['status\n','stop\n'].includes(input)){c.end('Invalid command\n');return}
     const stop=input==='stop\n';if(stop)stopping=true;
     c.end(JSON.stringify({cluster:m.id,state:stopping?'stopping':'running'}));if(stop)requestStop();
    });
   });
   server.maxConnections=4;
   await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(socketPath(root),()=>{server.removeListener('error',reject);resolve()})});
   listening=true;server.on('error',requestStop);fs.chmodSync(socketPath(root),0o600);socketCheck(root);
   console.log('RUNNING — Open http://127.0.0.1:'+m.appPort+'/ in your browser. Use the separate Stop command or Ctrl+C.');
   await wait;
  }finally{
   // Keep the operation guard held until app drains, private socket closes and PG stops.
   try{await app.stop()}finally{if(listening)await new Promise(resolve=>server.close(resolve))}
  }
 })}finally{process.removeListener('SIGINT',requestStop);process.removeListener('SIGTERM',requestStop)}
 if(!await fullyStopped(a))throw Error('Shutdown not confirmed');console.log('STOPPED — application and dedicated database shut down.');
}
async function stop(a){
 if(!present(socketPath(a.root))){if(await fullyStopped(a)){console.log('STOPPED — already stopped.');return}throw Error('No verified manager; no signal sent')}
 await exchange(a,'stop');
 for(let i=0;i<80;i++){if(await fullyStopped(a)){if(load(a.root).m.id!==a.m.id)throw Error('Cluster identity changed');console.log('STOPPED — application and dedicated database shut down.');return}await sleep(350)}
 throw Error('Graceful shutdown not confirmed; do not force-kill');
}
function copyKey(a){if(process.platform!=='darwin')throw Error('Mac clipboard only');const child=spawnSync('/usr/bin/pbcopy',[],{input:a.s.access,stdio:['pipe','ignore','ignore'],timeout:5000});if(child.status!==0)throw Error('Clipboard unavailable');console.log('Access key copied privately. Paste only into local sign-in; clear clipboard afterwards.')}
async function backup(a,dir,key){
 if(!await fullyStopped(a))throw Error('Verified stopped cluster required');
 const p=spawnSync(process.execPath,[path.join(top,'v068/backup-local.js'),a.root,dir,key],{encoding:'utf8',timeout:220000,maxBuffer:65536,env:process.env});
 if(p.status!==0)throw Error('Backup failed');
 const m=p.stdout.match(/^Verified encrypted backup saved: (fictional-[A-Za-z0-9-]+\.tracker)$/m);
 if(!m)throw Error('Verification result missing');
 replacePrivate(path.join(a.root,'last-verified-backup.json'),Buffer.from(JSON.stringify({verifiedAt:new Date().toISOString(),filename:m[1]})),1024);
 console.log('Verified encrypted backup saved: '+m[1]);backupStatus(a.root);
}
async function main(){
 const [cmd,root,...args]=process.argv.slice(2);process.umask(0o077);
 if(['rotate-key','recover-key'].includes(cmd)){
  if(args.length!==1||args[0]!== (cmd==='rotate-key'?'--confirm-revoke-current-key':'--confirm-recover-and-revoke'))throw Error('Explicit confirmation required');
  const before=load(root,{allowAccessRecovery:true});if(before.m.mode!=='source'||!await fullyStopped(before))throw Error('Verified stopped source required');rotate(root,cmd==='recover-key');console.log('Access key replaced. Old access key revoked. Copy the new key privately before signing in.');return
 }
 const a=source(root);
 if(cmd==='backup'&&args.length===2)return backup(a,...args);
 if(args.length)throw Error('Invalid arguments');
 if(cmd==='start')return start(a);
 if(cmd==='status')return status(a);
 if(cmd==='stop')return stop(a);
 if(cmd==='copy-key')return copyKey(a);
 throw Error('Invalid command')
}
if(require.main===module)main().catch(()=>{console.error('Operation refused or not confirmed. Use status; do not delete guard/socket files or force-kill processes. Incomplete access rotation requires the explicit recover-key procedure.');process.exitCode=1});
module.exports={source,exchange,fullyStopped};
