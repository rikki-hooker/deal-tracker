// Explicit one-shot backup wrapper. No scheduler, installs, service or restore.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),{spawnSync}=require('node:child_process');
const {load,prerequisites}=require('../v064/local'),{privateFile}=require('../v063/backup');
const top=path.resolve(__dirname,'..');
function privateDirectory(p){const st=fs.lstatSync(p);if(!st.isDirectory()||st.uid!==process.getuid()||(st.mode&0o077)!==0)throw Error('Private directory required');return fs.realpathSync(p)}
function under(a,b){return a===b||a.startsWith(b+path.sep)}
function run(script,args){const p=spawnSync(process.execPath,[path.join(top,script),...args],{stdio:'inherit',timeout:200000,env:process.env});if(p.status!==0)throw Error('Backup command failed')}
try{
 const [root,dir,key,...rest]=process.argv.slice(2);
 if(rest.length||![root,dir,key].every(x=>typeof x==='string'&&path.isAbsolute(x)))throw Error('Absolute source, private backup folder and key required');
 prerequisites();const {m}=load(root);if(m.mode!=='source')throw Error('Fictional source required');
 const source=fs.realpathSync(root),destination=privateDirectory(dir),keys=privateDirectory(path.dirname(key));
 if(under(destination,source)||under(keys,source)||under(destination,keys)||under(keys,destination))throw Error('Keep key and backups in distinct private folders outside source');
 const bytes=privateFile(key,32);try{if(bytes.length!==32)throw Error('Invalid key')}finally{bytes.fill(0)}
 const stamp=new Date().toISOString().replace(/[:.]/g,'-'),archive=path.join(destination,'fictional-'+stamp+'-'+crypto.randomBytes(4).toString('hex')+'.tracker');
 run('v064/local.js',['backup',root,archive,key]);run('v063/backup-cli.js',['verify',archive,key]);console.log('Verified encrypted backup saved: '+path.basename(archive));
}catch{console.error('Backup refused or failed. Stop the application cleanly, verify the private source and destination, and do not delete or overwrite existing files.');process.exitCode=1}
