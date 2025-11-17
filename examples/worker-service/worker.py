"""
Secure Worker Service Example
Demonstrates security best practices for background workers
"""

import os
import sys
import time
import signal
import logging
from datetime import datetime
from typing import Optional
import json
import hashlib
from dataclasses import dataclass, asdict

# Secure environment variable handling
from dotenv import load_load_dotenv()

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('worker.log'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)


@dataclass
class WorkerConfig:
    """Worker configuration from environment variables"""
    queue_url: str
    max_workers: int = 5
    poll_interval: int = 10
    enable_metrics: bool = True
    log_level: str = "INFO"

    @classmethod
    def from_env(cls):
        """Load configuration from environment variables"""
        return cls(
            queue_url=os.environ.get('QUEUE_URL', 'redis://localhost:6379'),
            max_workers=int(os.environ.get('MAX_WORKERS', '5')),
            poll_interval=int(os.environ.get('POLL_INTERVAL', '10')),
            enable_metrics=os.environ.get('ENABLE_METRICS', 'true').lower() == 'true',
            log_level=os.environ.get('LOG_LEVEL', 'INFO')
        )


class SecureWorker:
    """Secure background worker implementation"""

    def __init__(self, config: WorkerConfig):
        self.config = config
        self.running = False
        self.processed_count = 0
        self.error_count = 0

        # Setup signal handlers for graceful shutdown
        signal.signal(signal.SIGTERM, self._handle_shutdown)
        signal.signal(signal.SIGINT, self._handle_shutdown)

        logger.info("Worker initialized with config: %s", asdict(config))

    def _handle_shutdown(self, signum, frame):
        """Handle graceful shutdown"""
        logger.info("Received shutdown signal: %s", signum)
        self.running = False

    def start(self):
        """Start worker processing"""
        logger.info("Starting worker...")
        self.running = True

        while self.running:
            try:
                self._process_tasks()
                time.sleep(self.config.poll_interval)
            except Exception as e:
                logger.error("Error in worker loop: %s", e, exc_info=True)
                self.error_count += 1
                time.sleep(5)  # Back off on error

        logger.info("Worker stopped. Processed: %d, Errors: %d",
                    self.processed_count, self.error_count)

    def _process_tasks(self):
        """Process tasks from queue (placeholder)"""
        # In production, this would connect to a message queue (Redis, RabbitMQ, etc.)
        logger.debug("Polling for tasks...")

        # Example task processing
        task = self._get_next_task()
        if task:
            self._process_task(task)

    def _get_next_task(self) -> Optional[dict]:
        """Get next task from queue (placeholder)"""
        # Placeholder - in production, fetch from actual queue
        return None

    def _process_task(self, task: dict):
        """Process a single task securely"""
        try:
            logger.info("Processing task: %s", task.get('id', 'unknown'))

            # Validate task structure
            if not self._validate_task(task):
                logger.warning("Invalid task structure: %s", task)
                return

            # Process based on task type
            task_type = task.get('type')
            if task_type == 'data_processing':
                self._process_data_task(task)
            elif task_type == 'notification':
                self._process_notification_task(task)
            else:
                logger.warning("Unknown task type: %s", task_type)
                return

            self.processed_count += 1
            logger.info("Task completed successfully: %s", task.get('id'))

        except Exception as e:
            logger.error("Error processing task: %s", e, exc_info=True)
            self.error_count += 1

    def _validate_task(self, task: dict) -> bool:
        """Validate task structure and required fields"""
        required_fields = ['id', 'type', 'payload']
        return all(field in task for field in required_fields)

    def _process_data_task(self, task: dict):
        """Process data processing task"""
        payload = task.get('payload', {})

        # Sanitize input data
        sanitized_data = self._sanitize_data(payload)

        # Process data (placeholder)
        logger.info("Processing data: %s", sanitized_data)

    def _process_notification_task(self, task: dict):
        """Process notification task"""
        payload = task.get('payload', {})

        # Validate notification payload
        if 'recipient' not in payload or 'message' not in payload:
            logger.warning("Invalid notification payload")
            return

        # Send notification (placeholder)
        logger.info("Sending notification to: %s", payload['recipient'])

    def _sanitize_data(self, data: dict) -> dict:
        """Sanitize input data to prevent injection attacks"""
        # Remove potentially dangerous characters/patterns
        sanitized = {}
        for key, value in data.items():
            if isinstance(value, str):
                # Remove SQL injection patterns, XSS attempts, etc.
                sanitized[key] = value.replace("'", "").replace('"', "").replace(";", "")
            elif isinstance(value, dict):
                sanitized[key] = self._sanitize_data(value)
            else:
                sanitized[key] = value
        return sanitized

    def get_metrics(self) -> dict:
        """Get worker metrics"""
        return {
            'processed_count': self.processed_count,
            'error_count': self.error_count,
            'error_rate': self.error_count / max(self.processed_count, 1),
            'uptime': time.time(),
            'status': 'running' if self.running else 'stopped'
        }


def main():
    """Main entry point"""
    logger.info("=== Secure Worker Service Starting ===")

    # Load configuration
    config = WorkerConfig.from_env()

    # Initialize and start worker
    worker = SecureWorker(config)

    try:
        worker.start()
    except KeyboardInterrupt:
        logger.info("Interrupted by user")
    except Exception as e:
        logger.error("Fatal error: %s", e, exc_info=True)
        sys.exit(1)

    logger.info("=== Worker Service Stopped ===")


if __name__ == '__main__':
    main()
