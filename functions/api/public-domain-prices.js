async function ensureDescriptionColumn(db){
  const columns=await db.prepare("PRAGMA table_info(domain_prices)").all();
  if(!(columns.results||[]).some(column=>column.name==="description")){
    await db.prepare("ALTER TABLE domain_prices ADD COLUMN description TEXT NOT NULL DEFAULT ''").run();
  }
}
function json(data,status=200){return new Response(JSON.stringify(data),{status,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}});}
export async function onRequest({request,env}){
  if(request.method!=="GET") return json({error:"Method not allowed."},405);
  if(!env.WEBSTUDIO_DB) return json({error:"Domain prices are temporarily unavailable."},503);
  try{
    await ensureDescriptionColumn(env.WEBSTUDIO_DB);
    const {results}=await env.WEBSTUDIO_DB.prepare("SELECT extension, price, description, is_active FROM domain_prices WHERE is_active = 1 ORDER BY extension").all();
    return json({prices:results||[]});
  }catch{
    return json({error:"Could not load domain prices."},500);
  }
}