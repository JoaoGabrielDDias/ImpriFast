const version='imprifast-20-01'
const shell=['./index.html','./manifest.webmanifest','./impri-192.png','./impri-512.png','./team20.webp','./zebra20.webp','./lesson0.webp','./lesson1.webp','./lesson2.webp','./lesson3.webp','./lesson4.webp','./lesson5.webp']
self.addEventListener('install',e=>e.waitUntil(caches.open(version).then(c=>c.addAll(shell)).then(()=>self.skipWaiting())))
self.addEventListener('activate',e=>e.waitUntil((async()=>{
 for(const k of await caches.keys())if(k.startsWith('imprifast-')&&k!==version)await caches.delete(k)
 await self.clients.claim()
})()))
self.addEventListener('fetch',e=>{
 const u=new URL(e.request.url)
 if(e.request.method!=='GET'||u.origin!==self.location.origin)return
 const base=self.registration.scope
 const file=u.pathname===new URL(base).pathname?shell[0]:shell.find(p=>new URL(p,base).pathname===u.pathname)
 if(!file)return
 e.respondWith((async()=>{
 const cache=await caches.open(version)
 try{
 const response=await fetch(e.request)
 if(response.ok&&response.type==='basic'&&!response.redirected)await cache.put(file,response.clone())
 return response
 }catch{return await cache.match(file)||Response.error()}
 })())
})
