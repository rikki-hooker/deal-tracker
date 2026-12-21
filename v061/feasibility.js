// Pure planning estimates. No provider client, credentials, billing or deployment capabilities.
// Current publicly documented free quotas; review again before any approval.
const limits=Object.freeze({renderHours:750,renderEgressGB:5,renderBuildMinutes:500,neonCUHours:100,neonStorageGB:1,neonEgressGB:5,neonHistoryHours:6});
function estimate(input){
 const keys=['days','webHoursPerDay','otherWebHours','webEgressGB','buildMinutes','dbHoursPerDay','averageCU','dbStorageGB','dbEgressGB'];
 if(!input||Object.keys(input).length!==keys.length||keys.some(k=>typeof input[k]!=='number'||!Number.isFinite(input[k])||input[k]<0)||!Number.isInteger(input.days)||input.days<28||input.days>31||input.webHoursPerDay>24||input.dbHoursPerDay>24||input.averageCU<.25||input.averageCU>2)throw Error('Invalid planning assumptions');
 const usage={renderHours:input.days*input.webHoursPerDay+input.otherWebHours,renderEgressGB:input.webEgressGB,renderBuildMinutes:input.buildMinutes,neonCUHours:input.days*input.dbHoursPerDay*input.averageCU,neonStorageGB:input.dbStorageGB,neonEgressGB:input.dbEgressGB};
 const ratio=Object.fromEntries(Object.entries(usage).map(([k,v])=>[k,v/limits[k]]));
 const exhausted=Object.keys(ratio).filter(k=>ratio[k]>=1),warning=Object.keys(ratio).filter(k=>ratio[k]>=.8&&ratio[k]<1);
 return {usage,warning,exhausted,disposition:exhausted.length?'hold-quota':warning.length?'review-near-limit':'within-modelled-quotas',productionAuthorized:false};
}
module.exports={estimate,limits};
