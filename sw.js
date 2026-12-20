const C='ohana-v53',FILES=['./','index.html','manifest.json','icon.svg','icon-192.png','icon-512.png','img/nani.jpg','img/nani-sq.jpg','img/chully.jpg','img/chully-sq.jpg','img/sky.jpg','img/sky2.jpg','img/sky3.jpg','img/sky4.jpg','img/sky5.jpg','img/sky6.jpg','img/sky7.jpg','fonts/plus-jakarta-sans-latin-400-normal.woff2','fonts/plus-jakarta-sans-latin-ext-400-normal.woff2','fonts/plus-jakarta-sans-latin-500-normal.woff2','fonts/plus-jakarta-sans-latin-ext-500-normal.woff2','fonts/plus-jakarta-sans-latin-600-normal.woff2','fonts/plus-jakarta-sans-latin-ext-600-normal.woff2','fonts/plus-jakarta-sans-latin-700-normal.woff2','fonts/plus-jakarta-sans-latin-ext-700-normal.woff2'];
self.addEventListener('install',e=>{e.waitUntil(caches.open(C).then(c=>c.addAll(FILES)));self.skipWaiting()});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==C).map(k=>caches.delete(k)))));self.clients.claim()});
self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method!=='GET'||u.origin!==location.origin)return;
  // Pages and data always check the server for a newer copy (the browser cache can otherwise hold an old version for 10 minutes).
  const fresh=e.request.mode==='navigate'||/\.(html|js|json)$|\/$/.test(u.pathname);
  e.respondWith(fetch(e.request,fresh?{cache:'no-cache'}:undefined).then(r=>{const cp=r.clone();caches.open(C).then(c=>c.put(e.request,cp));return r}).catch(()=>caches.match(e.request).then(r=>r||caches.match('index.html'))))});
self.addEventListener('push',e=>{let d={};try{d=e.data.json()}catch(x){d={title:'ʻOhana',body:e.data?e.data.text():''}}
  const opts={body:d.body||'',tag:d.tag||undefined,renotify:!!d.tag,icon:'icon-192.png',badge:'icon-192.png',data:d};
  if(d.done)opts.actions=[{action:'done',title:'Mark done'}];
  e.waitUntil(self.registration.showNotification(d.title||'ʻOhana',opts))});
self.addEventListener('notificationclick',e=>{const d=e.notification.data||{};e.notification.close();
  if(e.action==='done'&&d.done&&d.api){e.waitUntil(fetch(d.api+'/done',{method:'POST',headers:{'Content-Type':'text/plain'},body:JSON.stringify(d.done)}).catch(()=>{}));return}
  const url='./'+(d.url&&d.url.startsWith('#')?d.url:'');
  e.waitUntil(clients.matchAll({type:'window',includeUncontrolled:true}).then(cs=>{for(const c of cs){if('focus' in c){c.postMessage({go:url.slice(3)});return c.focus()}}return clients.openWindow(url)}))});
