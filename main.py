import argparse
import socket
import sqlite3
import time

from collector.read_events import get_latest_record_id, load_new_events
from database.connection import initialise_database
from database.repository import SecurityRepository
from detection.engine import DetectionEngine
from detection.registry import DETECTION_RULES

POLL_INTERVAL = 10
BATCH_SIZE = 5
RETRY_INTERVAL = 10
CLEANUP_INTERVAL = 3600  # 1 Hour


def parse_arguments(args=None):
    """Parse command-line arguments."""

    parser = argparse.ArgumentParser(description="Agentic AI EDR monitoring system")

    parser.add_argument(
        "--fresh",
        action="store_true",
        help="Skip historical events and monitor new activity.",
    )

    return parser.parse_args(args)


def cleanup_events(repository):
    """Remove expired events without associated alerts"""
    deleted_count = repository.delete_expired_events()
    print(f"[RETENTION] Removed {deleted_count} expired events.")


def initialise_fresh_checkpoint(
    repository: SecurityRepository,
    endpoint: str,
    channel: str,
) -> None:
    """Start monitoring from latest Sysmon record"""

    previous_checkpoint = repository.get_checkpoint(endpoint, channel)

    latest_record_id = get_latest_record_id()

    repository.save_checkpoint(
        endpoint,
        channel,
        latest_record_id,
    )

    print("[WARNING] Fresh monitoring mode enabled.")
    print("Historical uncollected events will be skipped.")
    print(f"Previous checkpoint: {previous_checkpoint}")
    print(f"New checkpoint: {latest_record_id}")


def process_events(
    engine: DetectionEngine,
    repository: SecurityRepository,
    endpoint: str,
    channel: str,
) -> int:
    """Retrieve, analyse and store a batch of new Sysmon events."""

    # Retrieve last processed record ID.
    last_record_id = repository.get_checkpoint(
        endpoint,
        channel,
    )

    # Retrieve new events after the checkpoint.
    events = load_new_events(
        last_record_id,
        BATCH_SIZE,
    )

    for event in events:
        record_id = event["EventRecordID"]

        # Check whether the event has already been stored.
        if repository.event_exists(event):
            print(f"Skipping duplicate event: {record_id}")

        else:
            # Analyse the event using detection rules.
            alerts = engine.analyse(event)

            # Store the event and associated alerts.
            event_id = repository.save_event_with_alerts(
                event,
                alerts,
            )

            print(f"Event Record ID: {record_id}")
            print(f"Process: {event['Image']}")
            print(f"Parent: {event['ParentImage']}")
            print(f"Alerts generated: {len(alerts)}")
            print(f"Stored database event ID: {event_id}")

            for alert in alerts:
                print(alert)

            print("-" * 80)

        # Advance checkpoint after successful processing
        # or confirmation that the event already exists.
        repository.save_checkpoint(
            endpoint,
            channel,
            record_id,
        )

    return len(events)


def main(args=None):
    """Run continuous endpoint monitoring."""

    # Parse command-line arguments.
    args = parse_arguments(args)

    # Windows-specific dependency.
    import pywintypes

    # Initialise database.
    initialise_database()

    # Set up detection engine and repository.
    engine = DetectionEngine(DETECTION_RULES)
    repository = SecurityRepository()

    # Identify the endpoint and channel.
    endpoint = socket.gethostname()
    channel = "Microsoft-Windows-Sysmon/Operational"

    if args.fresh:
        print("Collection mode: Fresh")
    else:
        print("Collection mode: Resume")

    print("EDR monitoring started.")
    print(f"Endpoint: {endpoint}")
    print(f"Polling interval: {POLL_INTERVAL} seconds")
    print(f"Batch size: {BATCH_SIZE}")
    print("Press Ctrl+C to stop monitoring.")
    print("-" * 80)

    try:
        # Initialise the checkpoint once in fresh mode.
        if args.fresh:
            initialise_fresh_checkpoint(
                repository,
                endpoint,
                channel,
            )

        last_cleanup = time.monotonic() - CLEANUP_INTERVAL

        while True:
            # Remove expired events periodically.
            if time.monotonic() - last_cleanup >= CLEANUP_INTERVAL:
                cleanup_events(repository)
                last_cleanup = time.monotonic()

            try:
                # Process one batch of events.
                event_count = process_events(
                    engine,
                    repository,
                    endpoint,
                    channel,
                )

                print(f"Batch completed: {event_count} events.")

                # Wait only when the batch is not full.
                if event_count < BATCH_SIZE:
                    time.sleep(POLL_INTERVAL)

            except pywintypes.error as error:
                # Insufficient Windows permissions.
                if error.winerror == 5:
                    print("[ERROR] Access denied.")
                    print("Run the collector as administrator.")
                    break

                # RPC server temporarily unavailable.
                elif error.winerror == 1722:
                    print(f"[ERROR] Windows API error: {error}")
                    print(f"Retrying in {RETRY_INTERVAL} seconds.")
                    time.sleep(RETRY_INTERVAL)

                # Unexpected Windows API error.
                else:
                    raise

            except sqlite3.OperationalError as error:
                # Database temporarily locked.
                if "locked" in str(error).lower():
                    print(f"[ERROR] Database error: {error}")
                    print(f"Retrying in {RETRY_INTERVAL} seconds.")
                    time.sleep(RETRY_INTERVAL)

                # Unexpected database error.
                else:
                    raise

    except KeyboardInterrupt:
        pass

    finally:
        print("\nEDR monitoring stopped.")


if __name__ == "__main__":
    main()
