async function authorized(request, env) {
 const token=(request.headers.get("Cookie")||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("admin_session="))?.slice(14);
 if(!token||!env.SESSION_SECRET)return false;
 const [issued,sig]=token.split("."); const t=Number(issued);
 if(!Number.isFinite(t)||Date.now()-t>28800000||t>Date.now()+60000)return false;
 const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(env.SESSION_SECRET),{name:"HMAC",hash:"SHA-256"},false,["verify"]);
 const raw=Uint8Array.from(atob(sig.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-sig.length%4)%4)),c=>c.charCodeAt(0));
 return crypto.subtle.verify("HMAC",key,raw,new TextEncoder().encode(issued));
}
export async function onRequest({request,env}) {
 if(!(await authorized(request,env)))return Response.json({error:"ابتدا وارد شوید."},{status:401});
 if(!env.DB)return Response.json({error:"اتصال پایگاه داده تنظیم نشده است."},{status:503});
 if(request.method==="GET"){const {results}=await env.DB.prepare("SELECT id,name,contact,plan,expires FROM customers ORDER BY id DESC LIMIT 500").all();return Response.json({customers:results});}
 if(request.method==="POST"){const b=await request.json().catch(()=>({}));const name=String(b.name||"").trim(),contact=String(b.contact||"").trim(),plan=String(b.plan||"").trim(),expires=String(b.expires||"").trim();if(!name||name.length>100||contact.length>160||plan.length>80|| (expires&&!/^\\d{4}-\\d{2}-\\d{2}$/.test(expires)))return Response.json({error:"اطلاعات واردشده معتبر نیست."},{status:400});await env.DB.prepare("INSERT INTO customers(name,contact,plan,expires) VALUES(?,?,?,?)").bind(name,contact,plan,expires).run();return Response.json({ok:true});}
 if(request.method==="DELETE"){const id=Number(new URL(request.url).searchParams.get("id"));if(!Number.isInteger(id)||id<1)return Response.json({error:"شناسه نامعتبر است."},{status:400});await env.DB.prepare("DELETE FROM customers WHERE id=?").bind(id).run();return Response.json({ok:true});}
 return new Response("Method Not Allowed",{status:405});
}