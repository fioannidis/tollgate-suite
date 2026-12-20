const {chromium}=require('playwright');
const UI='http://127.0.0.1:18081/';
const ok=(c,m)=>{console.log((c?'PASS ':'FAIL ')+m);if(!c)process.exitCode=1};
const api=async(p,b)=>(await fetch(UI.slice(0,-1)+p,b?{method:'POST',headers:{'X-Tollgate':'1'},body:JSON.stringify(b)}:{})).json();
(async()=>{
 const br=await chromium.launch({args:['--proxy-server=http://127.0.0.1:18080','--proxy-bypass-list=<-loopback>']});
 const uictx=await br.newContext({proxy:undefined});const errs=[];
 // UI page must not go through proxy: use a separate browser for the UI
 const br2=await chromium.launch();const ui=await br2.newPage({viewport:{width:1280,height:800}});
 ui.on('pageerror',e=>errs.push(e.message));
 await ui.goto(UI);
 const wctx=await br.newContext();let web=await wctx.newPage();
 // ---- INTERCEPT: hold, edit, forward
 await ui.click('#nav [data-t=proxy]');await ui.click('#itoggle');await ui.waitForFunction(()=>document.querySelector('#itoggle').textContent.includes('on'));
 ok(true,'intercept switched on from UI');
 const nav=web.goto('http://127.0.0.1:18099/page?x=1').catch(e=>e);
 await ui.waitForFunction(()=>document.querySelector('#iraw').value.includes('GET /page?x=1'),null,{timeout:8000});
 ok(true,'request held in intercept queue');
 let v=await ui.inputValue('#iraw');await ui.fill('#iraw',v.replace('x=1','x=EDITED'));
 await ui.click('#ifwd');await nav;
 ok((await web.textContent('body')).includes('seen:/page?x=EDITED'),'edited request reached server: '+(await web.textContent('body')));
 // ---- INTERCEPT: drop
 const nav2=web.goto('http://127.0.0.1:18099/dropme').then(()=>'loaded').catch(()=>'failed');
 await ui.waitForFunction(()=>document.querySelector('#iraw').value.includes('/dropme'),null,{timeout:8000});
 await ui.click('#idrop');ok(await nav2==='failed','dropped request never got a response');
 await web.close();web=await wctx.newPage();
 // ---- intercept off releases queue
 const nav3=web.goto('http://127.0.0.1:18099/held').then(()=>'loaded');
 await ui.waitForFunction(()=>document.querySelector('#iraw').value.includes('/held'),null,{timeout:8000});
 await ui.click('#itoggle');ok(await nav3==='loaded','turning intercept off released held request');
 // ---- HISTORY
 await ui.click('#ptabs [data-p=history]');await ui.waitForTimeout(1800);
 const rows=await ui.$$eval('#htable tbody tr',r=>r.length);ok(rows>=3,'history shows '+rows+' rows');
 await ui.fill('#hfilter','EDITED');await ui.waitForTimeout(200);
 ok((await ui.$$eval('#htable tbody tr',r=>r.length))===1,'history filter works');
 await ui.click('#htable tbody tr');await ui.waitForTimeout(400);
 ok((await ui.textContent('#hresp')).includes('seen:/page?x=EDITED'),'history response view');
 // send to repeater
 await ui.click('#hactions [data-a=repeater]');await ui.click('#rsend');await ui.waitForTimeout(800);
 ok((await ui.textContent('#rinfo')).includes('200'),'repeater from history: '+await ui.textContent('#rinfo'));
 ok((await ui.textContent('#rresp')).includes('x=EDITED'),'repeater response shown');
 // ---- INTRUDER with cooldown
 await ui.click('#nav [data-t=intruder]');
 await ui.fill('#ihost','127.0.0.1');await ui.fill('#iport','18099');
 await ui.selectOption('#iattack','cluster_bomb');
 await ui.fill('#itpl','GET /login?u=§a§&pw=§b§ HTTP/1.1\nHost: x\n\n');
 const sets=await ui.$$('#isets .card [data-f=list]');ok(sets.length===2,'two payload sets for two positions');
 await sets[0].fill('admin\nroot');await sets[1].fill('wrong\nsecret\nx');
 await ui.fill('#idelay','200');await ui.fill('#ithreads','2');
 const t0=Date.now();await ui.click('#istart');
 await ui.waitForFunction(()=>document.querySelector('#istatus').textContent.includes('done'),null,{timeout:15000});
 const el=Date.now()-t0;
 ok(el>=550,'cooldown respected (6 req, 2 threads, 200ms => '+el+'ms)');
 const res=await ui.$$eval('#rtable tbody tr',r=>r.map(x=>[...x.children].map(c=>c.textContent)));
 ok(res.length===6,'6 results');
 const hits=res.filter(r=>r[4]==='7').map(r=>r[2]).sort();
 ok(JSON.stringify(hits)==='["admin | secret","root | secret"]','intruder found correct creds by length: '+hits);
 await ui.click('#rtable tbody tr');await ui.waitForTimeout(300);
 ok((await ui.textContent('#iresp')).includes('HTTP/'),'intruder response viewer');
 // stop button
 await ui.fill('#idelay','500');await ui.fill('#ithreads','1');
 await ui.selectOption('#iattack','sniper');await ui.fill('#itpl','GET /s?v=§a§ HTTP/1.1\nHost: x\n\n');
 await (await ui.$('#isets .card [data-f=list]')).fill(Array.from({length:30},(_,i)=>'p'+i).join('\n'));
 await ui.click('#istart');await ui.waitForTimeout(1200);await ui.click('#istop');await ui.waitForTimeout(1500);
 const st=await ui.textContent('#istatus');const done=+st.split('/')[0];ok(done>0&&done<30,'stop halts attack at '+st);
 // ---- SETTINGS
 await ui.click('#nav [data-t=settings]');
 await ui.click('#raddrule');
 const tr=await ui.$('#rules tbody tr');
 await (await tr.$('[data-f=match]')).fill('Host: 127\\.0\\.0\\.1:18099');await (await tr.$('[data-f=replace]')).fill('Host: 127.0.0.1:18099\\r\\nX-Rule: injected');await (await tr.$('[data-f=regex]')).check();
 await ui.click('#rsave');await ui.waitForTimeout(500);
 let s=await api('/api/settings');ok(s.rules.length===1&&s.rules[0].regex===true,'match/replace rule saved');
 await web.goto('http://127.0.0.1:18099/rule');
 ok((await web.textContent('body')).includes('hdr=injected'),'rule rewrote live request: '+await web.textContent('body'));
 await ui.click('#mitm');await ui.waitForTimeout(400);s=await api('/api/settings');ok(s.mitm===false,'HTTPS decrypt toggle saved');
 await ui.click('#mitm');
 // scope
 await ui.click('#nav [data-t=target]');await ui.fill('#scope','only-this-host\\.test');await ui.click('#savescope');await ui.waitForTimeout(500);
 s=await api('/api/settings');ok(s.scope[0]==='only-this-host\\.test','scope saved');
 await ui.click('#nav [data-t=proxy]');await ui.click('#ptabs [data-p=intercept]');await ui.click('#itoggle');await ui.waitForTimeout(500);
 await web.goto('http://127.0.0.1:18099/outscope');ok((await web.textContent('body')).includes('/outscope'),'out-of-scope request not held while intercept on');
 await ui.click('#itoggle');
 await ui.click('#nav [data-t=target]');await ui.waitForTimeout(500);
 ok((await ui.textContent('#sitemap')).includes('127.0.0.1:18099'),'site map lists host');
 // ---- DECODER / COMPARER
 await ui.click('#nav [data-t=decoder]');await ui.fill('#dchain textarea','a b&c');await ui.selectOption('#dchain select','url_encode');await ui.waitForTimeout(400);
 const ta=await ui.$$('#dchain textarea');ok((await ta[1].inputValue())==='a%20b%26c','decoder url encode');
 await ui.selectOption('#dchain .row:nth-child(2) select','base64_encode');await ui.waitForTimeout(400);
 ok((await (await ui.$$('#dchain textarea'))[2].inputValue())==='YSUyMGIlMjZj','decoder chaining');
 await ui.click('#nav [data-t=comparer]');await ui.fill('#ca','the quick fox');await ui.fill('#cb','the slow fox');await ui.click('#cgo');await ui.waitForTimeout(400);
 ok((await ui.innerHTML('#cra')).includes('class="del">quick'),'comparer highlights diff');

 // ================= NEW: right-click menus, response intercept, numbers+grep, Open Chromium =================
 const flowsHas=async(f,t=15000)=>{const t0=Date.now();while(Date.now()-t0<t){const fl=await api('/api/flows');const m=fl.find(f);if(m)return m;await new Promise(r=>setTimeout(r,200))}return null};
 // right-click history row -> Send to Intruder
 await ui.click('#nav [data-t=proxy]');await ui.click('#ptabs [data-p=history]');await ui.fill('#hfilter','');
 await web.goto('http://127.0.0.1:18099/search?q=cats&page=2');await ui.waitForTimeout(1800);
 await ui.fill('#hfilter','search?q=cats');await ui.waitForTimeout(300);
 await ui.click('#htable tbody tr',{button:'right'});await ui.waitForSelector('#ctx div');
 const items=await ui.$$eval('#ctx div',d=>d.map(x=>x.textContent));
 ok(['Send to Repeater','Send to Intruder','Copy as curl command','Add host to scope'].every(i=>items.includes(i)),'history right-click menu: '+items.length+' items');
 await ui.click('#ctx div:text-is("Send to Intruder")');
 ok(await ui.evaluate(()=>document.querySelector('#s-intruder').classList.contains('on')),'right-click Send to Intruder opens Intruder');
 const tpl=await ui.inputValue('#itpl');
 ok(tpl.startsWith('GET /search?q=§cats§&page=§2§ HTTP/1.1'),'parameters auto-marked: '+tpl.split('\n')[0]);
 ok((await ui.inputValue('#ihost'))==='127.0.0.1'&&(await ui.inputValue('#iport'))==='18099','target filled in');
 ok((await ui.textContent('#ihint')).startsWith('2 position'),'position count shown');
 // right-click intruder template -> clear
 await ui.click('#itpl',{button:'right'});await ui.click('#ctx div:text-is("Clear all §")');ok(!(await ui.inputValue('#itpl')).includes('§'),'template menu clears markers');
 await ui.click('#itpl',{button:'right'});await ui.click('#ctx div:text-is("Auto-mark parameters")');ok((await ui.inputValue('#itpl')).includes('§cats§'),'template menu auto-mark');
 // numbers payload type + grep
 await ui.selectOption('#iattack','sniper');await ui.fill('#itpl','GET /login?u=a&pw=§x§ HTTP/1.1\nHost: x\n\n');
 const card=await ui.$('#isets .card');await (await card.$('[data-f=type]')).selectOption('numbers');
 await (await card.$('[data-f=from]')).fill('0');await (await card.$('[data-f=to]')).fill('4');await (await card.$('[data-f=step]')).fill('1');
 await (await card.$('[data-f=prefix]')).fill('sec');await (await card.$('[data-f=suffix]')).fill('ret');await ui.fill('#igrep','WELCOME');await ui.fill('#idelay','0');await ui.fill('#ithreads','3');
 await (await card.$('[data-f=prefix]')).fill('pw=');  // payloads: pw=0ret ... none match 'pw=secret'
 await ui.click('#istart');await ui.waitForFunction(()=>document.querySelector('#istatus').textContent.includes('done'),null,{timeout:15000});
 const nrows=await ui.$$eval('#rtable tbody tr',r=>r.map(x=>x.children[2].textContent));ok(nrows.length===5,'numbers 0..4 produced 5 requests: '+nrows);
 await (await card.$('[data-f=type]')).selectOption('list');await (await card.$('[data-f=prefix]')).fill('');await (await card.$('[data-f=suffix]')).fill('');
 await (await card.$('[data-f=list]')).fill('nope\nsecret\nzzz');await ui.click('#istart');
 await ui.waitForFunction(()=>document.querySelector('#istatus').textContent.includes('done'),null,{timeout:15000});await ui.waitForTimeout(300);
 const hit=await ui.$$eval('#rtable tbody tr.hit',r=>r.map(x=>x.children[2].textContent+'|'+x.children[6].textContent));
 ok(JSON.stringify(hit)==='["secret|WELCOME"]','grep highlights matching response: '+hit);
 await ui.click('#rtable tbody tr.hit');await ui.waitForTimeout(300);ok((await ui.textContent('#iresp')).includes('WELCOME'),'response tab');
 await ui.click('#ivtabs [data-v=req]');ok((await ui.textContent('#iresp')).includes('pw=secret'),'request tab shows what was sent');
 await ui.click('#rtable tbody tr.hit',{button:'right'});await ui.waitForSelector('#ctx div');await ui.click('#ctx div:text-is("Send request to Repeater")');
 await ui.waitForTimeout(300);ok((await ui.inputValue('#rreq')).includes('pw=secret'),'intruder result right-click -> Repeater');
 await api('/api/settings',{scope:[]});
 // response interception
 await ui.click('#nav [data-t=proxy]');await ui.click('#ptabs [data-p=intercept]');
 await ui.check('#iresp');await ui.click('#itoggle');await ui.waitForFunction(()=>document.querySelector('#itoggle').textContent.includes('on'));
 await web.close();web=await wctx.newPage();
 const rn=web.goto('http://127.0.0.1:18099/resp-test').then(()=>'ok');
 await ui.waitForFunction(()=>document.querySelector('#iinfo').textContent.startsWith('REQUEST'),null,{timeout:8000});await ui.click('#ifwd');
 await ui.waitForFunction(()=>document.querySelector('#iinfo').textContent.startsWith('RESPONSE'),null,{timeout:8000});
 ok((await ui.inputValue('#iraw')).includes('seen:/resp-test'),'response held and shown for editing');
 await ui.fill('#iraw',(await ui.inputValue('#iraw')).replace('seen:','HACKED:'));
 // right-click menu inside intercept editor
 await ui.click('#iraw',{button:'right'});const im=await ui.$$eval('#ctx div',d=>d.map(x=>x.textContent));ok(im.includes('Forward')&&im.includes('Drop')&&im.includes('Paste'),'intercept right-click menu');
 await ui.click('#ctx div:text-is("Forward")');await rn;
 ok((await web.textContent('body')).includes('HACKED:/resp-test'),'edited response reached the browser: '+await web.textContent('body'));
 await ui.uncheck('#iresp');
 // request right-click -> Send to Intruder from the intercept editor
 const rn2=web.goto('http://127.0.0.1:18099/ic?token=abc').then(()=>'ok');
 await ui.waitForFunction(()=>document.querySelector('#iraw').value.includes('/ic?token=abc'),null,{timeout:8000});
 await ui.click('#iraw',{button:'right'});await ui.click('#ctx div:text-is("Send to Intruder")');
 ok((await ui.inputValue('#itpl')).includes('token=§abc§'),'intercept editor right-click -> Intruder (auto-marked)');
 await ui.click('#nav [data-t=proxy]');await ui.click('#ifwd');await rn2;
 await ui.click('#itoggle');await ui.waitForTimeout(300);
 // ---- OPEN CHROMIUM button
 require('child_process').spawnSync('pkill',['-f','browser-profile']);
 await ui.fill('#browserurl','http://127.0.0.1:18099/by-button');await ui.click('#openbrowser');
 ok(!!(await flowsHas(f=>f.path==='/by-button')),'Open Chromium button launched a browser whose traffic goes through the proxy');
 require('child_process').spawnSync('pkill',['-f','browser-profile']);await new Promise(r=>setTimeout(r,800));
 await ui.fill('#browserurl','https://127.0.0.1:18443/secure-by-button');await ui.click('#openbrowser');
 const sf=await flowsHas(f=>f.path==='/secure-by-button'&&f.status);
 ok(!!sf&&sf.scheme==='https'&&sf.status===200,'launched Chromium decrypted HTTPS without a certificate warning: '+(sf&&sf.scheme+' '+sf.status));
 // intercept requests from the launched browser
 require('child_process').spawnSync('pkill',['-f','browser-profile']);await new Promise(r=>setTimeout(r,800));
 await ui.click('#itoggle');await ui.waitForFunction(()=>document.querySelector('#itoggle').textContent.includes('on'));
 await ui.fill('#browserurl','http://127.0.0.1:18099/held-in-chrome');await ui.click('#openbrowser');
 await ui.waitForFunction(()=>document.querySelector('#iraw').value.includes('/held-in-chrome'),null,{timeout:15000});
 ok(true,'request from the launched Chromium is held in Intercept');
 await ui.fill('#iraw',(await ui.inputValue('#iraw')).replace('/held-in-chrome','/edited-in-chrome'));await ui.click('#ifwd');
 const ef=await flowsHas(f=>f.path==='/edited-in-chrome'&&f.status===200);ok(!!ef&&ef.edited,'edited request from Chromium reached server');
 await ui.click('#itoggle');
 require('child_process').spawnSync('pkill',['-f','browser-profile']);
 ok(errs.length===0,'no JS errors '+JSON.stringify(errs));
 await br.close();await br2.close();
})().catch(e=>{console.log('CRASH',e.message);process.exit(1)});
