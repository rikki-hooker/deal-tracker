'use strict';
// Disposable fictional archive only. Ephemeral key; no provider, production or real records.
const fs=require('node:fs'),crypto=require('node:crypto'),assert=require('node:assert/strict'),path=require('node:path');
const lab=process.argv[2];assert.match(lab,/^\/tmp\/tracker-v074-integrated\.[A-Za-z0-9]+$/);assert.equal(process.argv.length,3);
const source=path.join(lab,'recovery-plain.dump'),sealed=path.join(lab,'recovery-authenticated.bin'),restored=path.join(lab,'recovery-restore.dump');
const plain=fs.readFileSync(source);assert.ok(plain.length>0&&plain.length<=64*1024*1024);
const key=crypto.randomBytes(32),nonce=crypto.randomBytes(12),aad=Buffer.from('V074 isolated revoked-state restore schema 1');
function decode(blob){const d=crypto.createDecipheriv('aes-256-gcm',key,blob.subarray(0,12));d.setAAD(aad);d.setAuthTag(blob.subarray(12,28));return Buffer.concat([d.update(blob.subarray(28)),d.final()])}
try{
 const c=crypto.createCipheriv('aes-256-gcm',key,nonce);c.setAAD(aad);
 const ciphertext=Buffer.concat([c.update(plain),c.final()]),blob=Buffer.concat([nonce,c.getAuthTag(),ciphertext]);
 fs.writeFileSync(sealed,blob,{mode:0o600,flag:'wx'});fs.unlinkSync(source);
 const tampered=Buffer.from(blob);tampered[tampered.length-1]^=1;assert.throws(()=>decode(tampered));
 const decoded=decode(fs.readFileSync(sealed));assert.equal(crypto.createHash('sha256').update(decoded).digest('hex'),crypto.createHash('sha256').update(plain).digest('hex'));
 fs.writeFileSync(restored,decoded,{mode:0o600,flag:'wx'});decoded.fill(0);
 console.log('V074_FICTIONAL_ARCHIVE_AUTHENTICATED_TAMPER_REJECTED');
}finally{key.fill(0);plain.fill(0)}
