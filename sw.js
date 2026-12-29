// Serves /<repo>/app/* by decrypting ciphertext with the keys of the projects unlocked in this browser.
// A path no unlocked project owns sends the visitor back to the password box.
const SCOPE = new URL(self.registration.scope).pathname.replace(/\/$/, '');   // /repo/app
const BASE = SCOPE.replace(/\/app$/, '');                                       // /repo
const maps = new Map();
function idb(){return new Promise((ok,no)=>{const r=indexedDB.open('ps-vault-v2',1);r.onupgradeneeded=()=>r.result.createObjectStore('k');r.onsuccess=()=>ok(r.result);r.onerror=()=>no(r.error)})}

async function active(){
  const db=await idb();
  try{
    return await new Promise((ok,no)=>{
      const out=[], c=db.transaction('k','readwrite').objectStore('k').openCursor();
      c.onsuccess=()=>{
        const r=c.result;
        if(!r){ok(out);return;}
        if(r.value?.raw && r.value.exp>Date.now())out.push({id:r.key,...r.value});else r.delete();
        r.continue();
      };
      c.onerror=()=>no(c.error);
    });
  }finally{db.close();}
}
async function clearKeys(){
  const db=await idb();
  try{
    await new Promise((ok,no)=>{
      const t=db.transaction('k','readwrite');
      t.objectStore('k').clear(); t.oncomplete=ok;t.onabort=()=>no(t.error);
    });
    maps.clear();
  }finally{db.close();}
}
async function dec(key, buf){ return crypto.subtle.decrypt({name:'AES-CBC', iv:buf.slice(0,16)}, key, buf.slice(16)); }
async function fetchBin(url){ const r = await fetch(url, {cache:'no-cache'}); if (!r.ok) throw new Error(r.status); return r.arrayBuffer(); }

// HTTP cache holds only ciphertext. Share in-flight directory lookups within a session.
async function lookup(r,fresh){
  const old=maps.get(r.id);
  if(old && old.exp===r.exp && old.until>Date.now() && !fresh)return old.pending;
  const item={exp:r.exp,until:Date.now()+300000};
  item.pending=(async()=>{
    const key=await crypto.subtle.importKey('raw',r.raw,{name:'AES-CBC'},false,['decrypt']);
    const response=await fetch(BASE+'/m/'+r.id+'.bin',{cache:fresh?'reload':'default'});
    if(!response.ok)throw Error('directory');
    const map=JSON.parse(new TextDecoder().decode(await dec(key,await response.arrayBuffer())));
    return {map,key};
  })();
  maps.set(r.id,item);
  try{return await item.pending;}
  catch(e){if(maps.get(r.id)===item)maps.delete(r.id);throw e;}
}
async function shared(rows){
  const cfg=await (await fetch(BASE+'/config.json',{cache:'no-cache'})).json();
  const have=new Map(rows.map(r=>[r.id,r]));
  if(!cfg.g||!cfg.entries.length||!cfg.entries.every(e=>have.has(e.id)&&e.share))return null;
  let raw=new Uint8Array(32);
  for(const e of cfg.entries){
    const key=await crypto.subtle.importKey('raw',have.get(e.id).raw,{name:'AES-CBC'},false,['decrypt']);
    const share=new Uint8Array(await dec(key,b64(e.share).buffer));
    raw=raw.map((x,i)=>x^share[i]);
  }
  const key=await crypto.subtle.importKey('raw',raw,{name:'AES-CBC'},false,['decrypt']);
  return {key,map:JSON.parse(new TextDecoder().decode(await dec(key,await fetchBin(BASE+'/m/'+cfg.g+'.bin'))))};
}
function match(t,path){
  const hit=t && (t.map[path]||t.map[path.split('?')[0]]);
  return Array.isArray(hit)?{key:t.key,hit}:null;
}
async function resolvePage(rows,path){
  for(const fresh of [false,true]){
    let failed=false;
    const results=rows.map(async r=>{
      try{
        const page=match(await lookup(r,fresh),path);
        if(page)return {...page,required:[r]};
      }catch(_){failed=true;}
      throw Error('miss');
    });
    try{return await Promise.any(results);}catch(_){}
    if(failed)throw Error('directory unavailable');
    if(!fresh){
      const page=match(await shared(rows),path);
      if(page)return {...page,required:rows};
    }
  }
  return null;
}
const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
// Media players (Safari in particular) ask for byte ranges and need a 206 answer to play video/audio.
function respond(req, body, type){
  const total = body.byteLength, range = req.headers.get('range');
  if (!/charset/i.test(type) && /^(text\/|application\/(json|x-ndjson|javascript)|image\/svg)/i.test(type)) type += '; charset=utf-8';
  const base = {'Content-Type': type, 'Cache-Control': 'no-store', 'Accept-Ranges': 'bytes'};
  const m = range && /^bytes=(\d*)-(\d*)$/.exec(range.trim());
  if (m && (m[1] !== '' || m[2] !== '')) {
    let start = m[1] === '' ? Math.max(0, total - Number(m[2])) : Number(m[1]);
    let end = m[1] !== '' && m[2] !== '' ? Math.min(Number(m[2]), total - 1) : total - 1;
    if (start >= total || start > end) return new Response(null, {status: 416, headers: {'Content-Range': 'bytes */' + total}});
    return new Response(body.slice(start, end + 1), {status: 206, headers: {...base, 'Content-Range': `bytes ${start}-${end}/${total}`, 'Content-Length': String(end - start + 1)}});
  }
  return new Response(body, {headers: {...base, 'Content-Length': String(total)}});
}
function notOnline(path){
  const html = '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>&#8203;</title>'
    + '<body style="font-family:-apple-system,system-ui,sans-serif;background:#f0f4f5;color:#152934;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0">'
    + '<div style="text-align:center;max-width:32rem;padding:1rem"><p>这个页面属于一个还没解锁的项目，或者只在本机研究站、没有放到网上。<br>'
    + 'This page belongs to a project not yet unlocked here, or exists only on the local research station.</p>'
    + '<p><a href="' + BASE + '/?next=' + encodeURIComponent(path) + '" style="color:#fff;background:#14635f;padding:.45rem .9rem;border-radius:.5rem;text-decoration:none">输入密码 Enter password</a></p>'
    + '<p><a href="javascript:history.back()" style="color:#14635f">返回 Back</a> · <a href="' + BASE + '/" style="color:#14635f">首页 Home</a></p></div></body>';
  return new Response(html, {status: 404, headers: {'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store'}});
}
function toLock(path){ return Response.redirect(BASE + '/?next=' + encodeURIComponent(path), 302); }

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', ev => ev.waitUntil(self.clients.claim()));

self.addEventListener('message', ev => { if(ev.data==='reload-keys') maps.clear(); });
self.addEventListener('fetch',ev=>{
  const url=new URL(ev.request.url);
  if(url.origin!==location.origin||!url.pathname.startsWith(SCOPE+'/'))return;
  ev.respondWith((async()=>{
    const route=url.pathname.slice(SCOPE.length),path=route+url.search;
    try{
      if(route==='/logout'){await clearKeys();return Response.redirect(BASE+'/?logout=1',302);}
      const rows=await active();
      for(const [id,m] of maps)if(!rows.some(r=>r.id===id&&m.exp===r.exp))maps.delete(id);
      if(!rows.length)return toLock(path);
      const page=await resolvePage(rows,path);
      if(!page)return notOnline(path);
      const body=await dec(page.key,await fetchBin(BASE+'/e/'+page.hit[0]+'.bin'));
      const now=await active();
      if(!page.required.every(r=>now.some(n=>n.id===r.id&&n.exp===r.exp)))return toLock(path);
      return respond(ev.request,body,page.hit[1]);
    }catch(_){
      return new Response('<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><body style="max-width:32em;margin:12vh auto;padding:1em;font:18px/1.7 system-ui"><p>页面暂时无法加载。请检查连接后刷新。若仍打不开，可回首页重新解锁。</p><button onclick="location.reload()">重试</button>　<a href="'+BASE+'/">首页</a>',{status:503,headers:{'Content-Type':'text/html;charset=utf-8','Cache-Control':'no-store'}});
    }
  })());
});
