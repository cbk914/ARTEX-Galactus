param(
    [string]$RuntimeImage = 'artex:local',
    [string]$GatewayImage = 'artex-security:gateway-policy-fixture'
)

# Disposable static-policy test. This does not install an operational gateway.
$ErrorActionPreference = 'Stop'
$suffix = [guid]::NewGuid().ToString('N').Substring(0, 12)
$network = "artex-policy-target-test-$suffix"
$volume = "artex-policy-socket-test-$suffix"
$target = "artex-policy-target-test-$suffix"
$gateway = "artex-policy-gateway-test-$suffix"
$sandbox = "artex-policy-sandbox-test-$suffix"
$socket = '/run/artex-gateway/gateway.sock'
$containers = [System.Collections.Generic.List[string]]::new()
$networkCreated = $false
$volumeCreated = $false

function Assert-DockerSuccess([string]$step) {
    if ($LASTEXITCODE -ne 0) { throw "$step failed (docker exit $LASTEXITCODE)" }
}

try {
    docker image inspect $RuntimeImage $GatewayImage | Out-Null
    Assert-DockerSuccess 'inspect local fixture images'
    docker network create --internal --label org.artex.test=go-gateway-policy $network | Out-Null
    Assert-DockerSuccess 'create disposable target network'
    $networkCreated = $true
    docker volume create --label org.artex.test=go-gateway-policy $volume | Out-Null
    Assert-DockerSuccess 'create disposable socket volume'
    $volumeCreated = $true
    docker run --rm --pull=never --network none --user 0:0 `
        --mount "type=volume,src=$volume,dst=/run/artex-gateway" `
        --entrypoint /bin/sh $RuntimeImage -c 'chown 10001:10001 /run/artex-gateway && chmod 0700 /run/artex-gateway'
    Assert-DockerSuccess 'set private socket volume ownership'

    docker run -d --rm --pull=never --network $network --name $target `
        --label org.artex.test=go-gateway-policy --read-only --cap-drop=ALL `
        --security-opt=no-new-privileges:true --user 10001:10001 `
        --memory=128m --pids-limit=32 --tmpfs /tmp:rw,nosuid,nodev,size=16m `
        --tmpfs /app/data:rw,nosuid,nodev,noexec,size=1m `
        --tmpfs /app/keys:rw,nosuid,nodev,noexec,size=1m `
        --entrypoint /usr/local/bin/python3 $RuntimeImage -m http.server 18080 --bind 0.0.0.0 | Out-Null
    Assert-DockerSuccess 'start synthetic target'
    $containers.Add($target)
    $targetReady = $false
    for ($i = 0; $i -lt 25; $i++) {
        docker exec $target /usr/local/bin/python3 -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:18080/", timeout=1).close()' 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $targetReady = $true; break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $targetReady) { throw 'synthetic target did not become ready' }
    $targetInfo = @(docker inspect $target | ConvertFrom-Json)[0]
    $targetIP = [string]$targetInfo.NetworkSettings.Networks.PSObject.Properties[$network].Value.IPAddress
    if (-not $targetIP) { throw 'synthetic target has no address' }

    docker run -d --rm --pull=never --network $network --name $gateway `
        --label org.artex.test=go-gateway-policy --read-only --cap-drop=ALL `
        --security-opt=no-new-privileges:true --user 10001:10001 `
        --memory=128m --pids-limit=32 `
        --mount "type=volume,src=$volume,dst=/run/artex-gateway" `
        $GatewayImage "--socket=$socket" '--hostname=target.test' "--peer-ip=$targetIP" '--campaign=71' '--port=18080' | Out-Null
    Assert-DockerSuccess 'start Go policy gateway'
    $containers.Add($gateway)

    docker run -d --rm --pull=never --network none --name $sandbox `
        --label org.artex.test=go-gateway-policy --read-only --cap-drop=ALL `
        --security-opt=no-new-privileges:true --user 10001:10001 `
        --memory=128m --pids-limit=32 `
        --mount "type=volume,src=$volume,dst=/run/artex-gateway,readonly" `
        --tmpfs /tmp:rw,nosuid,nodev,size=16m `
        --tmpfs /app/data:rw,nosuid,nodev,noexec,size=1m `
        --tmpfs /app/keys:rw,nosuid,nodev,noexec,size=1m `
        --entrypoint /bin/sh $RuntimeImage -c 'sleep 120' | Out-Null
    Assert-DockerSuccess 'start networkless sandbox'
    $containers.Add($sandbox)
    $sandboxInfo = @(docker inspect $sandbox | ConvertFrom-Json)[0]
    if ($sandboxInfo.HostConfig.NetworkMode -ne 'none' -or
        @($sandboxInfo.Mounts | Where-Object { $_.Type -ne 'tmpfs' -and ($_.Destination -ne '/run/artex-gateway' -or $_.RW) }).Count -ne 0) {
        throw 'sandbox has unexpected network or writable mount'
    }
    $ready = $false
    for ($i = 0; $i -lt 25; $i++) {
        docker exec $sandbox /bin/sh -c "test -S $socket" 2>$null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $ready) { throw 'Go gateway socket did not appear' }

    $client = @'
import socket, sys
path, ip = sys.argv[1:3]
def connect(authority):
    conn = socket.socket(socket.AF_UNIX)
    conn.settimeout(5)
    conn.connect(path)
    request = f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode()
    conn.sendall(request)
    response = b""
    while b"\r\n\r\n" not in response:
        part = conn.recv(4096)
        if not part: raise AssertionError("CONNECT closed before headers")
        response += part
    return conn, response.split(b"\r\n", 1)[0]
conn, status = connect("target.test:18080")
assert b" 200 " in status, status
conn.sendall(b"GET / HTTP/1.1\r\nHost: target.test\r\nConnection: close\r\n\r\n")
response = b""
while b"\r\n\r\n" not in response:
    part = conn.recv(4096)
    if not part: raise AssertionError("target closed before response headers")
    response += part
conn.close()
assert b" 200 OK" in response.split(b"\r\n", 1)[0], response[:100]
for authority in ("other.test:18080", f"{ip}:18080"):
    conn, status = connect(authority)
    assert b" 403 " in status, (authority, status)
    conn.close()
print("POLICY_OK")
'@
    $result = docker exec $sandbox /usr/local/bin/python3 -c $client $socket $targetIP
    Assert-DockerSuccess 'check allowed and denied CONNECT requests'
    if ($result -ne 'POLICY_OK') { throw "unexpected policy fixture result: $result" }
    $wrongUIDClient = @'
import socket, sys
conn = socket.socket(socket.AF_UNIX)
conn.settimeout(3)
try:
    conn.connect(sys.argv[1])
except PermissionError:
    pass
else:
    conn.sendall(b"CONNECT target.test:18080 HTTP/1.1\r\nHost: target.test:18080\r\n\r\n")
    assert conn.recv(4096) == b"", "gateway accepted a foreign peer UID"
conn.close()
print("PEER_DENIED")
'@
    $peerResult = docker exec --user 0:0 $sandbox /usr/local/bin/python3 -c $wrongUIDClient $socket
    Assert-DockerSuccess 'reject foreign gateway peer identity'
    if ($peerResult -ne 'PEER_DENIED') { throw "unexpected peer check result: $peerResult" }
    docker exec $sandbox curl --silent --noproxy '*' --max-time 2 --output /dev/null "http://${targetIP}:18080/" 2>$null
    if ($LASTEXITCODE -eq 0) { throw 'networkless sandbox reached target directly' }
    Write-Output 'POLICY FIXTURE ONLY: Go gateway allowed the synthetic hostname, rejected another host and direct IP; a foreign UID was denied by socket permissions or peer credentials; the networkless sandbox could not reach the target directly.'
} finally {
    foreach ($name in $containers) { docker rm -f -v $name 2>$null | Out-Null }
    if ($volumeCreated) { docker volume rm $volume 2>$null | Out-Null }
    if ($networkCreated) { docker network rm $network 2>$null | Out-Null }
}
