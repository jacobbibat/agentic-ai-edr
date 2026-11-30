import win32evtlog

from collector.sysmon_parser import SysmonParser


class SysmonCollector:
    """Retrieve events from the Windows Sysmon event log."""

    def __init__(self):
        self.channel = "Microsoft-Windows-Sysmon/Operational"

    def _query_events(
        self,
        query: str,
        direction: int,
        limit: int,
    ) -> list[str]:
        """Execute a Sysmon query and return raw XML events."""

        # Create a Windows query handle.
        handle = win32evtlog.EvtQuery(
            self.channel,
            win32evtlog.EvtQueryChannelPath | direction,
            query,
        )

        events = []
        event_handles = []

        try:
            # Retrieve a batch of event handles.
            event_handles = win32evtlog.EvtNext(handle, limit)

            for event_handle in event_handles:
                # Convert each Windows event into XML.
                event_xml = win32evtlog.EvtRender(
                    event_handle,
                    win32evtlog.EvtRenderEventXml,
                )

                events.append(event_xml)

        finally:
            # Release all individual event handles.
            for event_handle in event_handles:
                event_handle.Close()

            # Release the Windows query handle.
            handle.Close()

        return events

    def get_events(self, limit: int = 10) -> list[str]:
        """Retrieve the most recent Sysmon process creation events."""

        query = "*[System[EventID=1]]"

        return self._query_events(
            query,
            win32evtlog.EvtQueryReverseDirection,
            limit,
        )

    def get_new_events(
        self,
        last_record_id: int,
        limit: int = 100,
    ) -> list[str]:
        """Retrieve Sysmon events after the last processed record ID."""

        query = f"*[System[EventID=1 and EventRecordID > {last_record_id}]]"

        return self._query_events(
            query,
            win32evtlog.EvtQueryForwardDirection,
            limit,
        )

    def get_latest_record_id(self) -> int:
        """Retrieve the latest record ID from Sysmon channel"""

        events = self._query_events(
            "*",
            win32evtlog.EvtQueryReverseDirection,
            1,
        )

        # Return zero if event log is empty
        if not events:
            return 0

        # Parse the ;atest event
        parser = SysmonParser()
        event = parser.parse_event(events[0])

        return event["EventRecordID"]


if __name__ == "__main__":
    collector = SysmonCollector()

    latest_record_id = collector.get_latest_record_id()

    print(f"Latest Sysmon record ID: {latest_record_id}")
