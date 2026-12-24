// Private file publication, no secret output. Same-user, same-machine trust boundary.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {privateFile,writeNew}=require('../v063/backup');
const {present,syncDir,markerPath,acquire}=require('./guard');
const {load,stopped,prerequisites}=require('../v064/local');
function replacePrivate(file,bytes,max=8192){
 const root=path.dirname(file);
 if(present(file))privateFile(file,max);
 const tmp=path.join(root,'.publish-'+crypto.randomBytes(12).toString('hex'));
 let created=false;try{writeNew(tmp,bytes);created=true;fs.renameSync(tmp,file);syncDir(root)}finally{if(created&&present(tmp))fs.unlinkSync(tmp)}
}
function rotate(rootArg,recover=false){
 prerequisites();const first=load(rootArg,{allowAccessRecovery:true});const release=acquire(first.root);
 try{
  const {root,m,s}=load(rootArg,{allowAccessRecovery:recover});
  if(m.mode!=='source'||m.id!==first.m.id||!stopped(root)||present(path.join(root,'manager.sock')))throw Error('Stop the dedicated cluster first');
  const pending=markerPath(root);
  if(present(pending)){if(!recover)throw Error('Rotation incomplete');privateFile(pending,128)}
  else writeNew(pending,Buffer.from('rotation pending\n'));
  // Canonical server secret published first, client copy second. Pending marker
  // blocks every managed/legacy-launch entry in this candidate until both match.
  const next=crypto.randomBytes(32).toString('hex');
  replacePrivate(path.join(root,'secrets.json'),Buffer.from(JSON.stringify({...s,access:next})));
  replacePrivate(path.join(root,'access-key.txt'),Buffer.from(next+'\n'),65);
  const checked=load(root,{allowAccessRecovery:true});
  if(checked.s.access!==next||privateFile(path.join(root,'access-key.txt'),65).toString()!==next+'\n')throw Error('Publication mismatch');
  fs.unlinkSync(pending);syncDir(root);
  load(root);
 }finally{release()}
}
module.exports={rotate,replacePrivate};
