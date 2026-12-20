"""Kafka event publisher (confluent-kafka). Idempotent producer, acks=all.
TLS/mTLS settings are read from config so Tuesday's Kafka hardening is config-only."""
import json
import logging

from .config import Settings
from .logging_setup import log_event


class EventPublisher:
    def __init__(self, s: Settings):
        self.topic = s.kafka_topic
        self._p = None
        if not s.kafka_enabled:
            return
        from confluent_kafka import Producer

        conf = {
            "bootstrap.servers": s.kafka_bootstrap,
            "security.protocol": s.kafka_security_protocol,
            "enable.idempotence": True,
            "acks": "all",
            "client.id": s.service_name,
        }
        if s.kafka_ssl_ca:
            conf["ssl.ca.location"] = s.kafka_ssl_ca
        if s.kafka_ssl_cert and s.kafka_ssl_key:
            conf["ssl.certificate.location"] = s.kafka_ssl_cert
            conf["ssl.key.location"] = s.kafka_ssl_key
        self._p = Producer(conf)

    def publish(self, key: str, event: dict) -> None:
        if self._p is None:
            return

        def _cb(err, msg):
            if err is not None:
                log_event("kafka_publish_failed", logging.ERROR, error=str(err), key=key)

        try:
            self._p.produce(self.topic, key=key.encode(), value=json.dumps(event).encode(), on_delivery=_cb)
            self._p.poll(0)
        except Exception as e:  # never break the API response because the bus is down
            log_event("kafka_publish_failed", logging.ERROR, error=type(e).__name__, key=key)

    def close(self) -> None:
        if self._p is not None:
            self._p.flush(5)
