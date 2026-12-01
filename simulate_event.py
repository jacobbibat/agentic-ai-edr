import time
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from collector.sysmon_parser import SysmonParser
from database.connection import initialise_database
from database.repository import SecurityRepository
from detection.engine import DetectionEngine
from detection.registry import DETECTION_RULES


POWERSHELL = (
    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
)

WORD = (
    r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
)

EXPLORER = r"C:\Windows\explorer.exe"
NOTEPAD = r"C:\Windows\System32\notepad.exe"


# Demo1 : Microsoft word spawning Powershell
SCENARIO1 = {
    "name": "Word spawning encoded PowerShell",
    "Image": POWERSHELL,
    "ParentImage": WORD,
    "CommandLine": "powershell.exe -enc DEMO",
}

# Demo2: Encoded Powershell
SCENARIO2 = {
    "name": "Encoded PowerShell",
    "Image": POWERSHELL,
    "ParentImage": EXPLORER,
    "CommandLine": "powershell.exe -enc DEMO",
}

# Demo3: Encoded PowerShell from Word (Multiple alerts, 1 event)
SCENARIO3 = {
    "name": "Word spawning encoded PowerShell",
    "Image": POWERSHELL,
    "ParentImage": WORD,
    "CommandLine": "powershell.exe -enc DEMO",
}


def main():
    initialise_database()

    parser = SysmonParser()
    engine = DetectionEngine(DETECTION_RULES)
    repository = SecurityRepository()

    timestamp = datetime.now(timezone.utc)
    record_id = time.time_ns()

    raw_xml = rf"""
    <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System>
            <Provider Name="Microsoft-Windows-Sysmon"/>
            <EventID>1</EventID>
            <Version>5</Version>
            <Level>4</Level>
            <Task>1</Task>
            <Opcode>0</Opcode>
            <TimeCreated SystemTime="{timestamp.isoformat()}"/>
            <EventRecordID>{record_id}</EventRecordID>
            <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
            <Computer>DEMO-ENDPOINT</Computer>
        </System>
        <EventData>
            <Data Name="UtcTime">{timestamp.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]}</Data>
            <Data Name="ProcessId">33580</Data>
            <Data Name="Image">{escape(SCENARIO3["Image"])}</Data>
            <Data Name="CommandLine">{escape(SCENARIO3["CommandLine"])}</Data>
            <Data Name="ParentImage">{escape(SCENARIO3["ParentImage"])}</Data>
            <Data Name="ParentProcessId">24560</Data>
            <Data Name="User">DEMO-ENDPOINT\DemoUser</Data>
            <Data Name="DemoEvent">True</Data>
            <Data Name="SimulationName">{escape(SCENARIO1["name"])}</Data>
        </EventData>
    </Event>
    """

    print("Synthetic raw Sysmon event:")
    print(raw_xml)

    # Parse the raw XML.
    event = parser.parse_event(raw_xml)

    # Analyse the event.
    alerts = engine.analyse(event)

    # Store the event and alerts.
    repository.save_event_with_alerts(event, alerts)


if __name__ == "__main__":
    main()