// 사용법: node lock.mjs 비밀번호
// app.html(원본)을 비밀번호로 암호화해 index.html(공개용)로 만든다.
// gemini-key.txt가 있으면 그 키를 암호화되는 본문 안에 넣는다(비밀번호를 아는 사람만 사용).
import {readFileSync,writeFileSync,existsSync} from 'node:fs';
import {webcrypto as C} from 'node:crypto';
const pw=process.argv[2];
if(!pw||pw.length<6){console.error('비밀번호를 6자 이상으로 넣어 주세요: node lock.mjs 비밀번호');process.exit(1);}
let html=readFileSync('app.html','utf8');
if(existsSync('gemini-key.txt')){
  const k=readFileSync('gemini-key.txt','utf8').replace(/^\uFEFF/,'').trim();
  if(!/^[\w.-]{20,}$/.test(k)){console.error('gemini-key.txt의 키 모양이 이상해요. 키 한 줄만 넣어 주세요.');process.exit(1);}
  html=html.replace("'__GEMINI_KEY__'",()=>JSON.stringify(k));console.log('바로 쓰기 키를 넣었어요.');
}else console.log('gemini-key.txt가 없어서 바로 쓰기 없이 만들어요.');
const ITER=600000;
const b64=u=>Buffer.from(u).toString('base64');
const salt=C.getRandomValues(new Uint8Array(16)),iv=C.getRandomValues(new Uint8Array(12));
const base=await C.subtle.importKey('raw',new TextEncoder().encode(pw.normalize('NFC')),'PBKDF2',false,['deriveKey']);
const key=await C.subtle.deriveKey({name:'PBKDF2',salt,iterations:ITER,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['encrypt']);
const ct=await C.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode(html));
const page=`<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<meta name="referrer" content="strict-origin-when-cross-origin">
<title>브오클</title>
<style>
:root{color-scheme:light dark;--bg:light-dark(#fff,#111214);--ink:light-dark(#16181d,#e9eaec);--soft:light-dark(#5c6370,#9aa0aa);--line:light-dark(#e3e6ea,#2a2d32);--acc:light-dark(#2257d6,#6f9bff);--bad:light-dark(#b42318,#ff8a80)}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--ink);font:16px/1.6 system-ui,"Malgun Gothic",sans-serif}
form{width:min(360px,90vw);display:flex;flex-direction:column;gap:12px}
.brand{display:flex;align-items:center;gap:10px;margin-bottom:8px}
.mark{width:32px;height:32px;border-radius:9px;background:var(--ink);display:grid;place-items:center}.mark i{width:11px;height:11px;border-radius:50%;background:var(--acc)}
h1{margin:0;font-size:22px;font-weight:600}
p{margin:0;color:var(--soft);font-size:14px}
input[type=password]{font:inherit;min-height:46px;padding:0 14px;border:1px solid var(--line);border-radius:10px;background:var(--bg);color:var(--ink)}
input:focus-visible,button:focus-visible{outline:2px solid var(--acc);outline-offset:2px}
label{display:flex;gap:8px;align-items:center;font-size:14px;color:var(--soft);cursor:pointer}
label input{width:16px;height:16px;accent-color:var(--acc)}
button{font:inherit;font-weight:600;min-height:46px;border:0;border-radius:10px;background:var(--acc);color:#fff;cursor:pointer}
button:disabled{opacity:.5}
#msg{min-height:1.5em;color:var(--bad);font-size:14px}
</style>
</head>
<body>
<form id="f">
  <div class="brand"><span class="mark" aria-hidden="true"><i></i></span><h1>브오클</h1></div>
  <p>초대받은 분만 쓸 수 있어요. 받은 비밀번호를 넣어 주세요.</p>
  <input id="pw" type="password" aria-label="비밀번호" placeholder="비밀번호" autocomplete="current-password" autofocus required>
  <label><input id="rem" type="checkbox"> 이 기기에서 기억하기 (내 컴퓨터일 때만)</label>
  <button id="go" type="submit">열기</button>
  <div id="msg" role="alert"></div>
</form>
<script>
(()=>{
const D={salt:"${b64(salt)}",iv:"${b64(iv)}",ct:"${b64(new Uint8Array(ct))}",iter:${ITER}};
const u8=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const K='bok-lock-'+D.salt;
async function unlock(key){
  const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:u8(D.iv)},key,u8(D.ct));
  const html=new TextDecoder().decode(pt);
  document.open();document.write(html);document.close();
}
async function derive(pw){
  const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw.normalize('NFC')),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',salt:u8(D.salt),iterations:D.iter,hash:'SHA-256'},base,{name:'AES-GCM',length:256},true,['decrypt']);
}
(async()=>{try{const s=localStorage.getItem(K);if(s){const key=await crypto.subtle.importKey('raw',u8(s),'AES-GCM',false,['decrypt']);await unlock(key);}}catch{try{localStorage.removeItem(K)}catch{}}})();
document.getElementById('f').onsubmit=async e=>{
  e.preventDefault();
  const go=document.getElementById('go'),msg=document.getElementById('msg');
  go.disabled=true;go.textContent='확인 중…';msg.textContent='';
  try{
    const key=await derive(document.getElementById('pw').value);
    await crypto.subtle.decrypt({name:'AES-GCM',iv:u8(D.iv)},key,u8(D.ct));
    if(document.getElementById('rem').checked)try{localStorage.setItem(K,btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey('raw',key)))))}catch{}
    await unlock(key);
  }catch{
    msg.textContent='비밀번호가 맞지 않아요.';go.disabled=false;go.textContent='열기';document.getElementById('pw').select();
  }
};
})();
</script>
</body>
</html>
`;
writeFileSync('index.html',page);
console.log('index.html 만들었어요 ('+Math.round(page.length/1024)+'KB)');
