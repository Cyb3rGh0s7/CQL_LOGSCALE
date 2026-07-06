## Correlation 1 - ClickOnce App Writes Executable, Written File Runs, Then Resolves DNS

Purpose: detects the write-run-network-discovery chain without matching the campaign URL, file names, or hashes.

Why this helps: this catches payload staging where the written executable performs DNS after launch.

Schedule: every 10 minutes, search last 30 minutes, delay 3-5 minutes.

```logscale
correlate(
  ClickOnceApp: {
    #event_simpleName="ProcessRollup2" event_platform="Win" ParentBaseFileName="dfsvc.exe" ZoneIdentifier="3" TargetProcessId=*
  } include: [aid, ComputerName, UserName, FileName, TargetProcessId, ParentProcessId, ImageFileName, SHA256HashData],

  FileWrite: {
    in(#event_simpleName, values=["PeFileWritten", "NewExecutableWritten"]) event_platform="Win" ContextProcessId=* SHA256HashData=*
    | aid <=> ClickOnceApp.aid
    | ContextProcessId <=> ClickOnceApp.TargetProcessId
  } include: [aid, ComputerName, UserName, ContextProcessId, ContextBaseFileName, FileName, TargetFileName, SHA256HashData],

  WrittenRun: {
    #event_simpleName="ProcessRollup2" event_platform="Win" TargetProcessId=* SHA256HashData=*
    | aid <=> FileWrite.aid
    | SHA256HashData <=> FileWrite.SHA256HashData
  } include: [aid, ComputerName, UserName, FileName, TargetProcessId, ParentProcessId, ParentBaseFileName, GrandParentBaseFileName, ImageFileName, SHA256HashData],

  DnsAfterRun: {
    #event_simpleName="DnsRequest" event_platform="Win" ContextProcessId=* DomainName=*
    | aid <=> WrittenRun.aid
    | ContextProcessId <=> WrittenRun.TargetProcessId
  } include: [aid, ComputerName, ContextProcessId, ContextBaseFileName, DomainName],

  sequence=true,
  within=30m,
  root=WrittenRun,
  maxPerRoot=100
)
| groupBy(
    [ClickOnceApp.aid, ClickOnceApp.ComputerName, ClickOnceApp.UserName, WrittenRun.TargetProcessId, WrittenRun.FileName, WrittenRun.SHA256HashData],
    function=[
      count(DnsAfterRun.DomainName, as=dns_event_count),
      count(DnsAfterRun.DomainName, distinct=true, as=distinct_domain_count),
      collect([DnsAfterRun.DomainName, DnsAfterRun.ContextBaseFileName, DnsAfterRun.timestamp], limit=100)
    ],
    limit=2000
  )
)
```

Tuning:

- Add allowlists for approved ClickOnce apps or known software installers.
- If volume is high, require `FileWrite.TargetFileName` or `WrittenRun.ImageFileName` to be in user-writable paths.

## Correlation 2 - ClickOnce App Writes Executable, Written File Runs, Then Opens Network

Purpose: same as Correlation 1, but uses network connections instead of DNS.

Why this helps: this is the cleanest "file written gets run and calls out" chain.

Schedule: every 10 minutes, search last 30 minutes, delay 3-5 minutes.

```logscale
correlate(
  ClickOnceApp: {
    #event_simpleName="ProcessRollup2" event_platform="Win" ParentBaseFileName="dfsvc.exe" ZoneIdentifier="3" TargetProcessId=*
  } include: [aid, ComputerName, UserName, FileName, TargetProcessId, ParentProcessId, ImageFileName, SHA256HashData],

  FileWrite: {
    in(#event_simpleName, values=["PeFileWritten", "NewExecutableWritten"]) event_platform="Win" ContextProcessId=* SHA256HashData=*
    | aid <=> ClickOnceApp.aid
    | ContextProcessId <=> ClickOnceApp.TargetProcessId
  } include: [aid, ComputerName, UserName, ContextProcessId, ContextBaseFileName, FileName, TargetFileName, SHA256HashData],

  WrittenRun: {
    #event_simpleName="ProcessRollup2" event_platform="Win" TargetProcessId=* SHA256HashData=*
    | aid <=> FileWrite.aid
    | SHA256HashData <=> FileWrite.SHA256HashData
  } include: [aid, ComputerName, UserName, FileName, TargetProcessId, ParentProcessId, ParentBaseFileName, GrandParentBaseFileName, ImageFileName, SHA256HashData],

  ExternalNet: {
    #event_simpleName="NetworkConnectIP4" event_platform="Win" ContextProcessId=* RemoteAddressIP4=*
    | !cidr(field=RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"])
    | aid <=> WrittenRun.aid
    | ContextProcessId <=> WrittenRun.TargetProcessId
  } include: [aid, ComputerName, ContextProcessId, ContextBaseFileName, RemoteAddressIP4, RemotePort, RPort],

  sequence=true,
  within=30m
)
```

Tuning:

- This did not appear to be the main Handala beacon path in the sample; the ClickOnce app itself did most HTTPS beaconing. Keep this rule anyway because it catches a common variant.

## Correlation 3 - ClickOnce App Writes Executable, Then Same App Beacons

Purpose: catches the pattern observed here: the ClickOnce app writes payloads, then the same ClickOnce app process performs external network activity.

Why this helps: it avoids requiring the written child process itself to beacon.

Schedule: every 10 minutes, search last 30 minutes, delay 3-5 minutes.

```logscale
correlate(
  ClickOnceApp: {
    #event_simpleName="ProcessRollup2" event_platform="Win" ParentBaseFileName="dfsvc.exe" ZoneIdentifier="3" TargetProcessId=*
  } include: [aid, ComputerName, UserName, FileName, TargetProcessId, ParentProcessId, ImageFileName, SHA256HashData],

  FileWrite: {
    in(#event_simpleName, values=["PeFileWritten", "NewExecutableWritten", "NewScriptWritten"]) event_platform="Win" ContextProcessId=*
    | aid <=> ClickOnceApp.aid
    | ContextProcessId <=> ClickOnceApp.TargetProcessId
  } include: [aid, ComputerName, UserName, ContextProcessId, ContextBaseFileName, FileName, TargetFileName, SHA256HashData],

  ExternalNet: {
    #event_simpleName="NetworkConnectIP4" event_platform="Win" ContextProcessId=* RemoteAddressIP4=*
    | !cidr(field=RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"])
    | aid <=> ClickOnceApp.aid
    | ContextProcessId <=> ClickOnceApp.TargetProcessId
  } include: [aid, ComputerName, ContextProcessId, ContextBaseFileName, RemoteAddressIP4, RemotePort, RPort],

  sequence=true,
  within=30m
)
```

Tuning:

- Exclude approved ClickOnce applications.
- Consider requiring at least one of `PeFileWritten` or `NewExecutableWritten` by running a separate stricter version without script events.

## Correlation 4 - ClickOnce App Reflective DLL Behavior Then External Network

Purpose: ties reflective/injection-style telemetry to network activity from the same ClickOnce-launched process.

Why this helps: `CreateThreadReflectiveDll` and `ReflectiveDllOpenProcess` were directly associated with the recovered tree.

Schedule: every 10 minutes, search last 30 minutes, delay 3-5 minutes.

```logscale
correlate(
  ClickOnceApp: {
    #event_simpleName="ProcessRollup2" event_platform="Win" ParentBaseFileName="dfsvc.exe" ZoneIdentifier="3" TargetProcessId=*
  } include: [aid, ComputerName, UserName, FileName, TargetProcessId, ParentProcessId, ImageFileName, SHA256HashData],

  Reflective: {
    in(#event_simpleName, values=["CreateThreadReflectiveDll", "ReflectiveDllOpenProcess", "ReflectiveDotnetModuleLoad", "DllInjection", "InjectedThread"]) event_platform="Win" ContextProcessId=*
    | aid <=> ClickOnceApp.aid
    | ContextProcessId <=> ClickOnceApp.TargetProcessId
  } include: [aid, ComputerName, ContextProcessId, TargetProcessId, CallStackModuleNames],

  ExternalNet: {
    #event_simpleName="NetworkConnectIP4" event_platform="Win" ContextProcessId=* RemoteAddressIP4=*
    | !cidr(field=RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"])
    | aid <=> ClickOnceApp.aid
    | ContextProcessId <=> ClickOnceApp.TargetProcessId
  } include: [aid, ComputerName, ContextProcessId, ContextBaseFileName, RemoteAddressIP4, RemotePort, RPort],

  sequence=true,
  within=30m
)
```

Tuning:

- This is one of the best high-fidelity rules in the set.
- If `CallStackModuleNames` with `[MAPPED]` is high-signal in production, add it as an optional condition after baselining.

## Correlation 5 - Metadata Endpoint Probe Then External Network Same Process

Purpose: detects cloud metadata probing followed by external network from the same process, without naming the payload.

Why this helps: the sample included a connection to `169.254.169.254:80` from the fake ClickOnce context.

Schedule: every 10 minutes, search last 30 minutes, delay 3-5 minutes.

```logscale
correlate(
  MetadataProbe: {
    #event_simpleName="NetworkConnectIP4" event_platform="Win" ContextProcessId=* RemoteAddressIP4=*
    | cidr(field=RemoteAddressIP4, subnet=["169.254.169.254/32"])
    | (RemotePort="80" OR RPort="80")
  } include: [aid, ComputerName, ContextProcessId, ContextBaseFileName, RemoteAddressIP4, RemotePort, RPort],

  ExternalNet: {
    #event_simpleName="NetworkConnectIP4" event_platform="Win" ContextProcessId=* RemoteAddressIP4=*
    | !cidr(field=RemoteAddressIP4, subnet=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"])
    | aid <=> MetadataProbe.aid
    | ContextProcessId <=> MetadataProbe.ContextProcessId
  } include: [aid, ComputerName, ContextProcessId, ContextBaseFileName, RemoteAddressIP4, RemotePort, RPort],

  sequence=true,
  within=30m
)
```

Tuning:

- Exclude known cloud agents and cloud-hosted server OU/groups if this runs across cloud workloads.
- On workstations, this should be high signal.

## Correlation 6 - MOTW/ClickOnce Deployment Then Internet-Zone App Then File Write

Purpose: ties ClickOnce deployment artifacts to execution and subsequent payload write.

Why this helps: the raw dataset had `MotwWritten`, `DirectoryCreate`, `ExecutableDeleted`, `PeFileWritten`, and `NewExecutableWritten` around the ClickOnce deployment.

Schedule: every 15 minutes, search last 45 minutes, delay 3-5 minutes.

```logscale
correlate(
  Motw: {
    #event_simpleName="MotwWritten" event_platform="Win" ContextProcessId=* TargetFileName=*
  } include: [aid, ComputerName, ContextProcessId, FileName, TargetFileName],

  ClickOnceApp: {
    #event_simpleName="ProcessRollup2" event_platform="Win" ParentBaseFileName="dfsvc.exe" ZoneIdentifier="3" TargetProcessId=* ParentProcessId=*
    | aid <=> Motw.aid
    | ParentProcessId <=> Motw.ContextProcessId
  } include: [aid, ComputerName, UserName, FileName, TargetProcessId, ParentProcessId, ImageFileName, SHA256HashData],

  FileWrite: {
    in(#event_simpleName, values=["PeFileWritten", "NewExecutableWritten", "NewScriptWritten"]) event_platform="Win" ContextProcessId=*
    | aid <=> ClickOnceApp.aid
    | ContextProcessId <=> ClickOnceApp.TargetProcessId
  } include: [aid, ComputerName, UserName, ContextProcessId, ContextBaseFileName, FileName, TargetFileName, SHA256HashData],

  sequence=true,
  within=45m
)
```

Tuning:

- Use this as a hunt first. MOTW plus ClickOnce can be legitimate in organizations that still use ClickOnce heavily.

## Correlation 7 - ClickOnce App Launches Child That Fans Out To Shell Writes

Purpose: detects staged assembly behavior without matching `copy /b` or artifact names.

Why this helps: in the sample, `TestSetup.exe` spawned several `cmd.exe` children that wrote scripts and PE files.

Schedule: every 10 minutes, search last 20 minutes, delay 3-5 minutes.

```logscale
correlate(
  ClickOnceApp: {
    #event_simpleName="ProcessRollup2" event_platform="Win" ParentBaseFileName="dfsvc.exe" ZoneIdentifier="3" TargetProcessId=*
  } include: [aid, ComputerName, UserName, FileName, TargetProcessId, ParentProcessId, ImageFileName, SHA256HashData],

  LauncherShell: {
    #event_simpleName="ProcessRollup2" event_platform="Win" FileName="cmd.exe" TargetProcessId=* ParentProcessId=*
    | aid <=> ClickOnceApp.aid
    | ParentProcessId <=> ClickOnceApp.TargetProcessId
  } include: [aid, ComputerName, UserName, FileName, TargetProcessId, ParentProcessId, ParentBaseFileName, CommandLine],

  LaunchedChild: {
    #event_simpleName="ProcessRollup2" event_platform="Win" TargetProcessId=* ParentProcessId=*
    | aid <=> LauncherShell.aid
    | ParentProcessId <=> LauncherShell.TargetProcessId
    | FileName!="conhost.exe"
  } include: [aid, ComputerName, UserName, FileName, TargetProcessId, ParentProcessId, ParentBaseFileName, GrandParentBaseFileName, ImageFileName, SHA256HashData],

  ChildShell: {
    #event_simpleName="ProcessRollup2" event_platform="Win" FileName="cmd.exe" TargetProcessId=* ParentProcessId=*
    | aid <=> LaunchedChild.aid
    | ParentProcessId <=> LaunchedChild.TargetProcessId
  } include: [aid, ComputerName, UserName, FileName, TargetProcessId, ParentProcessId, ParentBaseFileName, CommandLine],

  ShellWrite: {
    in(#event_simpleName, values=["PeFileWritten", "NewExecutableWritten", "NewScriptWritten"]) event_platform="Win" ContextProcessId=*
    | aid <=> ChildShell.aid
    | ContextProcessId <=> ChildShell.TargetProcessId
  } include: [aid, ComputerName, UserName, ContextProcessId, ContextBaseFileName, FileName, TargetFileName, SHA256HashData],

  sequence=true,
  within=20m
)
```
