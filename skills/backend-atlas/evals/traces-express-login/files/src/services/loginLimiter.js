const Redis = require('ioredis');

const redis = new Redis(process.env.REDIS_URL);
const MAX_FAILURES = 5;

async function tooManyAttempts(email) {
  return Number(await redis.get(`login-fail:${email}`)) >= MAX_FAILURES;
}

async function recordFailure(email) {
  const key = `login-fail:${email}`;
  await redis.multi().incr(key).expire(key, 900).exec();
}

module.exports = { tooManyAttempts, recordFailure };
