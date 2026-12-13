// Dedicated session-affine pool only; never transaction-mode pooling.
const KEY=490049;
async function guarded(pool,work){const db=await pool.connect();let held=false;try{held=(await db.query('SELECT pg_try_advisory_lock_shared($1) AS ok',[KEY])).rows[0].ok;if(!held)return {status:503,data:{error:'Unavailable'}};if(!(await db.query('SELECT enabled FROM tracker_release_gate WHERE id=1')).rows[0]?.enabled)return {status:503,data:{error:'Unavailable'}};return await work()}finally{try{if(held)await db.query('SELECT pg_advisory_unlock_shared($1)',[KEY]);db.release()}catch(e){db.release(e)}}}
async function stop(pool){await pool.query('SELECT tracker_stop_release()');const db=await pool.connect();try{await db.query('BEGIN');await db.query('SELECT pg_advisory_xact_lock($1)',[KEY]);await db.query('COMMIT')}catch(e){await db.query('ROLLBACK');throw e}finally{db.release()}}
module.exports={guarded,stop};
