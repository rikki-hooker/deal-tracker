// Fictional fixture initializer only. Caller supplies an independently verified isolated DB owner.
const {fields,records}=require('../demo-data.json');
const account=621,user=622,person=623,ids=[624,625];
async function seedFictional(pool){
 const db=await pool.connect();try{
 if((await db.query('SELECT current_database() AS db')).rows[0].db!=='tracker_staging')throw Error('Wrong target');
 await db.query('BEGIN');const gate=await db.query('SELECT enabled FROM tracker_release_gate WHERE id=1 FOR SHARE');if(gate.rowCount!==1||gate.rows[0].enabled!==false)throw Error('Gate must be disabled');
 if((await db.query('SELECT 1 FROM transaction_records WHERE account_id=$1',[account])).rowCount)throw Error('Fixture already exists');
 for(let i=0;i<ids.length;i++){const values=Object.fromEntries(fields.map((f,j)=>[f.id,records[i].values[j]]));await db.query('INSERT INTO transaction_records(account_id,deal_id,field_values) VALUES($1,$2,$3)',[account,ids[i],values]);await db.query('INSERT INTO transaction_access VALUES($1,$2,$3,$4,true)',[account,ids[i],user,person])}
 await db.query('COMMIT');
 }catch(e){await db.query('ROLLBACK').catch(()=>{});throw e}finally{db.release()}
}
module.exports={seedFictional,ids,claims:Object.freeze({accountId:account,userId:user,personId:person})};
