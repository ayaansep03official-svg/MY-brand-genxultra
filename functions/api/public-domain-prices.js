function json(data,status=200){return new Response(JSON.stringify(data),{status,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"public, max-age=60"}})}
export async function onRequest({request,env}){
  if(request.method!=="GET")return json({error:"Method not allowed."},405);
  if(!env.SUPER_ADMIN_DB)return json({error:"Domain prices are temporarily unavailable. Check the SUPER_ADMIN_DB binding."},503);
  try{
    const {results}=await env.SUPER_ADMIN_DB.prepare("SELECT extension,price,description,is_active FROM domain_prices WHERE is_active=1 ORDER BY extension").all();
    return json({prices:results||[]});
  }catch(error){
    console.error("Public domain prices API error:",error);
    return json({error:"Could not load domain prices. Apply the Super Admin workspace migration and check the SUPER_ADMIN_DB binding."},503);
  }
}
