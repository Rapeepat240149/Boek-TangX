const CACHE='withdrawal-tracker-v18';
const ASSETS=['./','./index.html','./manifest.json','./icon.svg','./icon-192.png','./icon-512.png',...[0,1,2,3,4,5,6,7].map(i=>'./beasts/b'+i+'.webp')];
const CDN_HOST='cdn.jsdelivr.net';
self.addEventListener('install',e=>e.waitUntil(caches.open(CACHE).then(c=>c.addAll(ASSETS))));
self.addEventListener('message',e=>{if(e.data==='SKIP_WAITING')self.skipWaiting()});
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==CACHE).map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{
  const req=e.request;if(req.method!=='GET')return;
  const url=new URL(req.url);
  if(url.origin===location.origin){e.respondWith(staleWhileRevalidate(req));return}
  if(url.hostname===CDN_HOST)e.respondWith(cacheFirst(req));
});
async function staleWhileRevalidate(req){
  const c=await caches.open(CACHE);
  const cached=await c.match(req,{ignoreSearch:true});
  const net=fetch(req).then(r=>{if(r&&r.ok)c.put(req,r.clone());return r}).catch(()=>null);
  if(cached){net.catch(()=>{});return cached}
  const r=await net;
  if(r)return r;
  if(req.mode==='navigate'){const home=await c.match('./index.html');if(home)return home}
  return new Response('ออฟไลน์',{status:503,headers:{'Content-Type':'text/plain; charset=utf-8'}});
}
async function cacheFirst(req){
  const c=await caches.open(CACHE);
  const hit=await c.match(req);if(hit)return hit;
  try{const r=await fetch(req);if(r&&(r.ok||r.type==='opaque'))c.put(req,r.clone());return r}
  catch(e){return new Response('',{status:504})}
}
