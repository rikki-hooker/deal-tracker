// Private, fail-closed cooperative operation guard for a verified local cluster.
// No stale-lock deletion: a crash must be investigated by the operator.
const fs=require('node:fs'),path=require('node:path');
const lockPath=root=>path.join(root,'.tracker-operation');
const markerPath=root=>path.join(root,'.access-rotation-pending');
function present(p){try{fs.lstatSync(p);return true}catch(e){if(e.code==='ENOENT')return false;throw e}}
function syncDir(root){const fd=fs.openSync(root,'r');try{fs.fsyncSync(fd)}finally{fs.closeSync(fd)}}
function acquire(root){const p=lockPath(root);fs.mkdirSync(p,{mode:0o700});const st=fs.lstatSync(p);let released=false;return ()=>{if(released)return;const now=fs.lstatSync(p);if(!now.isDirectory()||now.dev!==st.dev||now.ino!==st.ino||now.uid!==process.getuid())throw Error('Operation guard changed');fs.rmdirSync(p);released=true}}
module.exports={lockPath,markerPath,present,syncDir,acquire};
