export async function onRequestPost({request, env}) {
  const { password } = await request.json().catch(() => ({}));
  if (!env.ADMIN_PASSWORD || !env.SESSION_SECRET) return Response.json({error:"تنظیمات مدیر کامل نیست."},{status:503});
  if (typeof password !== "string" || password.length > 200 || password !== env.ADMIN_PASSWORD)
    return Response.json({error:"رمز عبور نادرست است."},{status:401});
  const issued = Date.now().toString();
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.SESSION_SECRET), {name:"HMAC",hash:"SHA-256"}, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(issued));
  const token = issued + "." + btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
  return new Response(JSON.stringify({ok:true}), {headers:{"Content-Type":"application/json","Set-Cookie":`admin_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`}});
}