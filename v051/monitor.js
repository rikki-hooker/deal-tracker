// Fixed-schema telemetry only, no URLs, headers, cookies, IDs, SQL or error text.
function operationalMonitor({clock=Date.now,windowMs=300000,emit=()=>{}}={}){
 let events=[],lastAlert=false;const allowed=new Set(['request','health','shutdown','maintenance','recovery']);
 function record(event,status,durationMs){if(!allowed.has(event)||!Number.isInteger(status)||status<100||status>599||!Number.isFinite(durationMs)||durationMs<0)return;const now=clock();events=events.filter(x=>x.at>now-windowMs);events.push({at:now,event,status,ms:Math.min(Math.round(durationMs),3600000)});if(events.length>10000)events.shift();try{emit({event,status,durationMs:Math.min(Math.round(durationMs),3600000)})}catch{}}
 function snapshot(){const now=clock();events=events.filter(x=>x.at>now-windowMs);const req=events.filter(x=>x.event==='request'),n=req.length,errors=req.filter(x=>x.status>=500).length,ms=req.map(x=>x.ms).sort((a,b)=>a-b),p95=n?ms[Math.ceil(n*.95)-1]:0;
  const operationalFailure=events.some(x=>x.event!=='request'&&x.status>=500),alert=operationalFailure||(n>=20&&(errors/n>.02||p95>2000));
  if(alert!==lastAlert){lastAlert=alert;try{emit({event:alert?'alert_open':'alert_clear'})}catch{}}
  return {n,errors,p95,operationalFailure,alert};
 }
 return {record,snapshot};
}
module.exports={operationalMonitor};
