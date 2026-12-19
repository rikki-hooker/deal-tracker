// Operator-only runner. A failed/timed-out drain leaves durable draining=true;
// restart with a fresh generation or retry finish with the same generation.
async function beginDrain(pool){return (await pool.query('SELECT tracker_begin_drain() AS generation')).rows[0].generation}
async function finishDrain(pool,generation){if(typeof generation!=='string'||!/^\d+$/.test(generation))throw Error('Invalid generation');return (await pool.query('SELECT tracker_finish_drain($1::bigint) AS finished',[generation])).rows[0].finished}
async function stopAndDrain(pool){const generation=await beginDrain(pool);return {generation,drained:await finishDrain(pool,generation)}}
module.exports={beginDrain,finishDrain,stopAndDrain};
