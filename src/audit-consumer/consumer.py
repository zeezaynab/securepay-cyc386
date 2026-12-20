"""audit-consumer: reads transfers.events from Kafka and writes an append-only JSON audit trail
to stdout (shipped to Loki / QRadar by P4). Adds simple rule-based risk flags that P2's ML
model can use as labels/features."""
import json
import os
import signal
import sys
from datetime import datetime, timezone

from confluent_kafka import Consumer, KafkaException

HIGH_VALUE_CENTS = int(os.getenv("HIGH_VALUE_CENTS", "500000"))  # 5,000.00
running = True


def out(event: str, level: str = "INFO", **fields):
    rec = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
           "level": level, "service": "audit-consumer", "event": event, **fields}
    sys.stdout.write(json.dumps(rec, default=str, ensure_ascii=True) + "\n")
    sys.stdout.flush()


def stop(*_):
    global running
    running = False


def build_consumer() -> Consumer:
    conf = {
        "bootstrap.servers": os.environ["KAFKA_BOOTSTRAP"],
        "group.id": os.getenv("KAFKA_GROUP_ID", "audit-consumer"),
        "security.protocol": os.getenv("KAFKA_SECURITY_PROTOCOL", "PLAINTEXT"),
        "enable.auto.commit": False,  # commit only after the audit record is written
        "auto.offset.reset": "earliest",
    }
    for env, key in (("KAFKA_SSL_CA", "ssl.ca.location"),
                     ("KAFKA_SSL_CERT", "ssl.certificate.location"),
                     ("KAFKA_SSL_KEY", "ssl.key.location")):
        if os.getenv(env):
            conf[key] = os.environ[env]
    return Consumer(conf)


def main():
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    c = build_consumer()
    c.subscribe([os.getenv("KAFKA_TOPIC", "transfers.events")])
    out("service_start")
    try:
        while running:
            msg = c.poll(1.0)
            if msg is None:
                continue
            if msg.error():
                out("kafka_error", "ERROR", error=str(msg.error()))
                continue
            try:
                ev = json.loads(msg.value())
                if not isinstance(ev, dict) or ev.get("type") != "transfer.created":
                    raise ValueError("unexpected event shape")
            except Exception as e:
                # poison / tampered message: record it, don't crash the consumer
                out("audit_invalid_event", "WARNING", error=type(e).__name__,
                    partition=msg.partition(), offset=msg.offset())
                c.commit(msg, asynchronous=False)
                continue
            flags = []
            if int(ev.get("amount_cents", 0)) >= HIGH_VALUE_CENTS:
                flags.append("high_value")
            out("audit_transfer", "INFO",
                transfer_id=ev.get("transfer_id"), user_sub=ev.get("user_sub"),
                username=ev.get("username"), from_account_id=ev.get("from_account_id"),
                to_account_id=ev.get("to_account_id"), amount_cents=ev.get("amount_cents"),
                src_ip=ev.get("src_ip"), request_id=ev.get("request_id"),
                event_ts=ev.get("ts"), risk_flags=flags,
                partition=msg.partition(), offset=msg.offset())
            c.commit(msg, asynchronous=False)
    except KafkaException as e:
        out("kafka_fatal", "ERROR", error=str(e))
        raise
    finally:
        c.close()


if __name__ == "__main__":
    main()
