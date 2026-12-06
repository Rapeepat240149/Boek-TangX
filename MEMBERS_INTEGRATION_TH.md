# คู่มือต่อแอป (index.html) เข้ากับระบบสมาชิกจริง

เซิร์ฟเวอร์ (`worker.js`) ทำเสร็จและพร้อม deploy แล้ว (ดู `SETUP_TH.md`) เอกสารนี้คือส่วนที่ต้องแก้ใน `index.html`
เพื่อ (1) ตัดฟีเจอร์ "บัญชีส่วนกลาง/sync local" ที่ไม่ได้ใช้ออก (2) เปลี่ยนระบบสมาชิกจาก localStorage ล้วนๆ
ให้คุยกับเซิร์ฟเวอร์จริง โดยแอดมินกับสมาชิกแยกสิทธิ์กันชัดเจนทุกจุด

## 1) ลบฟีเจอร์บัญชีส่วนกลาง (shared wallet) และ sync แบบเดิมออก

ลบ/ไม่ใช้ส่วนต่อไปนี้ทั้งหมด (ค้นด้วยคำเหล่านี้ใน index.html แล้วลบทั้งบล็อก):

- UI: ตัวเลือก "กระเป๋า" (`recordWallet`, `slipWallet`, `bWallet`, ตัวกรอง `recordsWallet`) — เปลี่ยนให้เหลือกระเป๋าเดียวต่อบัญชี ไม่ต้องเลือก
- UI: ทั้งพาเนล `#syncPanel` (☁️ ซิงก์บัญชีส่วนกลางข้ามเครื่อง) และปุ่ม/ช่องทุกตัวข้างใน (`syncCodeOut`, `syncLeave`, `syncOnlyAdmin`, `syncAdminOff`, `syncPill`, `syncStatus`, `syncDot`)
- JS: ตัวแปรและฟังก์ชัน `SHARED_KEY`, `sharedSnap`, `splitRecords`, `mergeShared`, `writeSharedStore`, `state.shared`, `walletRecs`, `walletBudget`, `walletCatBudgets`, `canEditRecord` (เพราะไม่มี record ที่เป็นของคนอื่นแล้ว — ทุกคนแก้ของตัวเองได้เสมอ), ทุกจุดที่เช็ค `wallet==='shared'`
- JS: ทั้งบล็อกคอมเมนต์ `/* ===== v17: ซิงก์บัญชีส่วนกลางข้ามเครื่อง ... ===== */` ทั้งหมด (ฟังก์ชัน `syncCfg`, `scheduleSync`, `syncNow`, `makeJoinCode`, ปุ่มเข้าร่วม/ออกจากห้อง)
- ลบฟิลด์ `wallet` และ `by` ออกจาก record object ทุกจุดที่สร้าง record (ไม่ต้องเก็บแล้ว เพราะไม่มีกระเป๋าส่วนกลางให้ระบุเจ้าของ)

ผลคือทุกบัญชีมีกระเป๋าเดียวของตัวเอง ส่วนที่เคย "ส่วนกลาง" หายไป (ฟีเจอร์ที่ไม่ได้ใช้ร่วมกับใคร)

## 2) ใส่ตัวเชื่อมเซิร์ฟเวอร์ (วางไว้ต้นไฟล์ ใกล้ๆ ตัวแปร config เดิม)

```js
const API_BASE='https://withdrawal-tracker-members.xxxx.workers.dev'; // URL จาก wrangler deploy
const INVITE_KEY=''; // ถ้าตั้ง secret INVITE_KEY ไว้ฝั่งเซิร์ฟเวอร์ ใส่ค่าเดียวกันที่นี่ (หรือเปลี่ยนเป็นช่องให้ผู้ใช้กรอกเอง)
let authToken=localStorage.getItem('wt_token')||'';
function authHeaders(json){const h={};if(authToken)h['Authorization']='Bearer '+authToken;if(json)h['Content-Type']='application/json';return h}
async function api(path,opts={}){
  const res=await fetch(API_BASE+path,{method:opts.method||'GET',headers:{...authHeaders(true),...(opts.invite?{'X-Invite':INVITE_KEY}:{})},body:opts.body?JSON.stringify(opts.body):undefined});
  let data;try{data=await res.json()}catch{data={ok:false,error:'bad_response'}}
  if(!res.ok||!data.ok){const err=new Error(ERR_TH[data.error]||data.error||'เกิดข้อผิดพลาด');err.code=data.error;throw err}
  return data;
}
const ERR_TH={invalid_credentials:'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง',account_disabled:'บัญชีนี้ถูกปิดใช้งาน',username_taken:'มีชื่อผู้ใช้นี้แล้ว',bad_username:'ชื่อผู้ใช้ไม่ถูกต้อง (a-z 0-9 _ . - 3-32 ตัว)',bad_password:'รหัสผ่านต้องยาว 8-200 ตัว',invite_required:'ต้องใส่รหัสเชิญจึงจะสมัครสมาชิกได้',conflict:'มีการบันทึกจากเครื่องอื่นใหม่กว่า กรุณารีโหลดแล้วลองใหม่',unauthorized:'กรุณาเข้าสู่ระบบใหม่',admin_only:'เฉพาะผู้ดูแลระบบ'};
```

## 3) แทนที่ฟังก์ชันระบบบัญชี (แทนที่ `getUsers/setUsers/authLogin/authSubmit/changeOwnPw` เดิมทั้งหมด)

```js
async function apiRegister(username,password){return(await api('/v1/register',{method:'POST',invite:true,body:{username,password}})).user}
async function apiLogin(username,password){const r=await api('/v1/login',{method:'POST',body:{username,password}});authToken=r.token;localStorage.setItem('wt_token',authToken);return r.user}
async function apiLogoutServer(){try{await api('/v1/logout',{method:'POST'})}catch{}authToken='';localStorage.removeItem('wt_token')}
async function apiMe(){return(await api('/v1/me')).user}
async function apiChangePassword(oldPassword,newPassword){return await api('/v1/change-password',{method:'POST',body:{oldPassword,newPassword}})}

// ดึง/บันทึกข้อมูลแอปของบัญชีที่ล็อกอินอยู่ จากเซิร์ฟเวอร์ (แทน localStorage STATE_KEY เดิม)
let lastServerUpdated=0;
async function pullState(){
  const r=await api('/v1/data');lastServerUpdated=r.updated;
  state=r.blob?sanitizeState(JSON.parse(r.blob)):emptyState();
}
let pushTimer=0;
function schedulePush(){clearTimeout(pushTimer);pushTimer=setTimeout(pushState,800)}
async function pushState(){
  try{const r=await api('/v1/data',{method:'PUT',body:{blob:JSON.stringify(state),baseUpdated:lastServerUpdated}});lastServerUpdated=r.updated}
  catch(ex){if(ex.code==='conflict'){toast('มีข้อมูลใหม่กว่าจากเครื่องอื่น กำลังโหลดล่าสุด...');await pullState();renderAll()}else toast('บันทึกขึ้นเซิร์ฟเวอร์ไม่สำเร็จ (ออฟไลน์อยู่?)')}
}
```

ใน `saveState()` เดิม ให้เรียก `schedulePush()` แทน (หรือเพิ่มต่อจาก) การเขียน `localStorage` — จะเก็บ localStorage ไว้เป็น cache สำรองเวลาออฟไลน์ก็ได้ แต่แหล่งข้อมูลจริงคือเซิร์ฟเวอร์

ใน `authSubmit` / `startSession` เดิม ให้เรียก `apiLogin`/`apiRegister` แล้วตามด้วย `await pullState()` ก่อน `renderAll()`

## 4) หน้าแอดมิน — ใช้ข้อมูลจริงจากเซิร์ฟเวอร์

แทนที่ `getUsers()` / `admUserAction` / `createUser` เดิมด้วย:

```js
async function admUsersRender(){
  const box=$('admUsers');if(!box||session?.role!=='admin')return;
  const {users}=await api('/v1/admin/users');
  box.innerHTML=users.map(u=>{const self=u.id===session.id;
    return `<div class="item"><div class="item-main"><div class="item-title">${escapeHtml(u.username)} ${u.role==='admin'?'🛡️':''}${self?' (คุณ)':''}${u.active?'':' · ⛔ ปิดอยู่'}${u.mustChange?' · ⏳ รอตั้งรหัสใหม่':''}</div>
    <div class="item-actions" style="flex-wrap:wrap"><button class="mini" data-uact="role" data-id="${u.id}" ${self?'disabled':''}>${u.role==='admin'?'ลดเป็นผู้ใช้':'เลื่อนเป็นแอดมิน'}</button><button class="mini" data-uact="toggle" data-id="${u.id}" ${self?'disabled':''}>${u.active?'ปิดบัญชี':'เปิดบัญชี'}</button><button class="mini" data-uact="reset" data-id="${u.id}">รีเซ็ตรหัส</button><button class="mini" data-uact="del" data-id="${u.id}" ${self?'disabled':''}>ลบ</button></div></div></div>`;
  }).join('')||'<div class="empty">ไม่มีผู้ใช้</div>';
}
async function admUserAction(act,id){
  try{
    if(act==='role'){const u=(await api('/v1/admin/users')).users.find(x=>x.id===id);await api(`/v1/admin/users/${id}`,{method:'PATCH',body:{role:u.role==='admin'?'user':'admin'}})}
    else if(act==='toggle'){const u=(await api('/v1/admin/users')).users.find(x=>x.id===id);await api(`/v1/admin/users/${id}`,{method:'PATCH',body:{active:!u.active}})}
    else if(act==='reset'){if(!await ask('รีเซ็ตรหัสผ่าน?','สร้างรหัสชั่วคราวและบังคับให้ตั้งใหม่เมื่อเข้าระบบ'))return;
      const tmp=genPw();await api(`/v1/admin/users/${id}`,{method:'PATCH',body:{resetPassword:tmp}});await ask('รหัสผ่านชั่วคราว (แจ้งผู้ใช้ทราบ)',tmp)}
    else if(act==='del'){if(!await ask('ลบบัญชีนี้ถาวร?','ข้อมูลของสมาชิกคนนี้จะถูกลบทั้งหมด'))return;await api(`/v1/admin/users/${id}`,{method:'DELETE'})}
    admUsersRender();
  }catch(ex){toast(ex.message)}
}
async function createUser(){
  const u=$('nuName').value.trim().toLowerCase(),pw=$('nuPw').value,role=$('nuRole').value==='admin'?'admin':'user';
  try{
    await api('/v1/register',{method:'POST',invite:true,body:{username:u,password:pw}});
    if(role==='admin'){const {users}=await api('/v1/admin/users');const nu=users.find(x=>x.username===u);if(nu)await api(`/v1/admin/users/${nu.id}`,{method:'PATCH',body:{role:'admin'}})}
    $('nuName').value='';$('nuPw').value='';admUsersRender();toast('สร้างบัญชีแล้ว');
  }catch(ex){toast(ex.message)}
}
```

## 5) สรุปสิ่งที่ได้

- สมาชิกสมัคร/ล็อกอินจริง ข้อมูลผูกกับบัญชีบนเซิร์ฟเวอร์ ข้ามอุปกรณ์ได้ (ไม่ใช่ localStorage ต่อเครื่องอีกต่อไป)
- แอดมินแยกสิทธิ์ชัดเจน จัดการสมาชิกทุกคน (role/active/รีเซ็ตรหัส/ลบ), ดู/แก้ข้อมูลหลังบ้านได้ผ่าน `GET/PUT /v1/admin/users/:id/data`
- ไม่มีฟีเจอร์ "บัญชีส่วนกลาง" ที่ไม่ได้ใช้แล้ว
- เซิร์ฟเวอร์ฟรี (Cloudflare Workers + D1 free tier)
- รูปสลิป ยังเก็บในเครื่อง (IndexedDB) เหมือนเดิม — ถ้าต้องการให้ข้ามเครื่องด้วย ต้องเพิ่ม endpoint อัปโหลดรูปแยกต่างหาก (แจ้งได้ถ้าต้องการให้ทำเพิ่ม)
