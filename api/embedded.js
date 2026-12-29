// Obsolete V0.3.1 public endpoint: never fall through to legacy credentials on
// the V0.7.2 development candidate. main and historical source remain unchanged.
module.exports=(_req,res)=>{
 res.setHeader('Cache-Control','no-store');
 res.setHeader('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'");
 res.status(503).json({error:'Unavailable'});
};
