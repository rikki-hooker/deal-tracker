// Read-only CLI. No keys generated, no secret handling, no network access.
const fs=require('node:fs'),{inspectPacket}=require('./approval');
function read(file){const st=fs.statSync(file);if(!st.isFile()||st.size>65536)throw Error('Invalid input');return JSON.parse(fs.readFileSync(file,'utf8'))}
try{
 if(process.argv.length!==4)throw Error('Usage');
 const result=inspectPacket(read(process.argv[2]),read(process.argv[3]));process.stdout.write(JSON.stringify(result)+'\n');if(!result.valid)process.exitCode=1;
}catch{process.stdout.write('{"valid":false,"disposition":"hold"}\n');process.exitCode=1}
