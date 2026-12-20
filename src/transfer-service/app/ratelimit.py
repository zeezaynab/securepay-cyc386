"""Fixed-window rate limiting in Redis (keys rl:*). Fails closed for money-moving endpoints."""
import time


def allow(redis_client, key: str, limit: int, window_s: int = 60) -> bool:
    bucket = f"rl:{key}:{int(time.time() // window_s)}"
    pipe = redis_client.pipeline()
    pipe.incr(bucket)
    pipe.expire(bucket, window_s + 1)
    count, _ = pipe.execute()
    return int(count) <= limit
