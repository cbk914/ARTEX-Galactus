param(
    [string]$BrokerImage = 'artex-security:broker-gateway-volume-check',
    [string]$GatewayImage = 'artex-security:gateway-policy-fixture',
    [string]$RuntimeImage = 'artex:local'
)

# Disposable end-to-end transport fixture with static synthetic policy only.
$ErrorActionPreference = 'Stop'
$suffix = [guid]::NewGuid().ToString('N').Substring(0, 12)
$brokerName = "artex-transport-broker-$suffix"
$brokerVolume = "artex-transport-control-$suffix"
$targetNetwork = "artex-transport-target-$suffix"
$targetName = "artex-transport-target-$suffix"
$gatewayName = "artex-transport-gateway-$suffix"
$brokerSocket = '/run/artex-broker/broker.sock'
$gatewaySocket = '/run/artex-gateway/gateway.sock'
$brokerCreated = $false
$volumeCreated = $false
$networkCreated = $false
$targetCreated = $false
$gatewayCreated = $false
$fixtureFailed = $false
$handles = [System.Collections.Generic.List[string]]::new()

function Assert-Exit([string]$step) {
    if ($LASTEXITCODE -ne 0) { throw "$step failed (docker exit $LASTEXITCODE)" }
}

function Invoke-Broker([string]$method, [string]$path, [string]$body = '') {
    $args = @('run', '--rm', '--pull=never', '--network', 'none', '--user', '0:0',
        '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges:true',
        '--mount', "type=volume,src=$brokerVolume,dst=/run/artex-broker",
        '--tmpfs', '/app/data:rw,nosuid,nodev,noexec,size=1m',
        '--tmpfs', '/app/keys:rw,nosuid,nodev,noexec,size=1m',
        '--entrypoint', 'curl', $RuntimeImage, '--silent', '--show-error', '--fail',
        '--unix-socket', $brokerSocket, '--request', $method,
        '--header', 'Content-Type: application/json')
    if ($body) { $args += @('--data-binary', $body) }
    $args += "http://broker$path"
    $result = docker @args
    Assert-Exit "broker $method $path"
    return $result
}

try {
    docker image inspect $BrokerImage $GatewayImage $RuntimeImage | Out-Null
    Assert-Exit 'inspect local fixture images'
    $sandboxDigest = docker image inspect $RuntimeImage --format '{{.Id}}'
    Assert-Exit 'inspect sandbox digest'
    $baseline = @(docker ps -a --filter label=org.artex.sandbox.token --format '{{.ID}}')

    docker volume create --label org.artex.test=broker-go-transport $brokerVolume | Out-Null
    Assert-Exit 'create disposable broker journal volume'
    $volumeCreated = $true
    docker network create --internal --label org.artex.test=broker-go-transport $targetNetwork | Out-Null
    Assert-Exit 'create disposable target network'
    $networkCreated = $true

    docker run -d --pull=never --name $brokerName --network none `
        --label org.artex.test=broker-go-transport `
        --read-only --cap-drop=ALL --security-opt=no-new-privileges:true `
        --memory=512m --pids-limit=64 --user 0:0 `
        --mount 'type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock' `
        --mount "type=volume,src=$brokerVolume,dst=/run/artex-broker" `
        --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m `
        --env DOCKER_HOST=unix:///var/run/docker.sock `
        $BrokerImage --docker-path=/usr/local/bin/docker --image=$sandboxDigest --socket=$brokerSocket | Out-Null
    Assert-Exit 'start disposable broker'
    $brokerCreated = $true

    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        docker run --rm --pull=never --network none --user 0:0 `
            --mount "type=volume,src=$brokerVolume,dst=/run/artex-broker" `
            --tmpfs /app/data:rw,nosuid,nodev,noexec,size=1m `
            --tmpfs /app/keys:rw,nosuid,nodev,noexec,size=1m `
            --entrypoint /bin/sh $RuntimeImage -c "test -S $brokerSocket" 2>$null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $ready) { throw 'disposable broker did not become ready' }

    docker run -d --rm --pull=never --network $targetNetwork --name $targetName `
        --label org.artex.test=broker-go-transport --read-only --cap-drop=ALL `
        --security-opt=no-new-privileges:true --user 10001:10001 `
        --memory=128m --pids-limit=32 `
        --tmpfs /tmp:rw,nosuid,nodev,size=16m `
        --tmpfs /app/data:rw,nosuid,nodev,noexec,size=1m `
        --tmpfs /app/keys:rw,nosuid,nodev,noexec,size=1m `
        --entrypoint /usr/local/bin/python3 $RuntimeImage -m http.server 18080 --bind 0.0.0.0 | Out-Null
    Assert-Exit 'start synthetic target'
    $targetCreated = $true
    $targetReady = $false
    for ($i = 0; $i -lt 30; $i++) {
        docker exec $targetName /usr/local/bin/python3 -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:18080/", timeout=1).close()' 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $targetReady = $true; break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $targetReady) { throw 'synthetic target did not become ready' }
    $targetInfo = @(docker inspect $targetName | ConvertFrom-Json)[0]
    $targetIP = [string]$targetInfo.NetworkSettings.Networks.PSObject.Properties[$targetNetwork].Value.IPAddress
    if (-not $targetIP) { throw 'synthetic target has no address' }

    $a = Invoke-Broker 'POST' '/v1/sandboxes' '{"campaign_id":71}' | ConvertFrom-Json
    $handles.Add($a.handle)
    $ownedA = @(docker ps -a --filter label=org.artex.sandbox.token --format '{{.ID}}' | Where-Object { $_ -and $_ -notin $baseline })
    if ($ownedA.Count -ne 1) { throw 'first broker sandbox was not uniquely identified' }
    $b = Invoke-Broker 'POST' '/v1/sandboxes' '{"campaign_id":72}' | ConvertFrom-Json
    $handles.Add($b.handle)
    $ownedB = @(docker ps -a --filter label=org.artex.sandbox.token --format '{{.ID}}' | Where-Object { $_ -and $_ -notin $baseline -and $_ -notin $ownedA })
    if ($ownedB.Count -ne 1) { throw 'second broker sandbox was not uniquely identified' }

    $infoA = @(docker inspect $ownedA[0] | ConvertFrom-Json)[0]
    $infoB = @(docker inspect $ownedB[0] | ConvertFrom-Json)[0]
    $mountA = @($infoA.Mounts | Where-Object Destination -eq '/run/artex-gateway')
    $mountB = @($infoB.Mounts | Where-Object Destination -eq '/run/artex-gateway')
    if ($infoA.HostConfig.NetworkMode -ne 'none' -or $infoB.HostConfig.NetworkMode -ne 'none' -or
        $mountA.Count -ne 1 -or $mountB.Count -ne 1 -or $mountA[0].RW -or $mountB[0].RW -or
        $mountA[0].Name -eq $mountB[0].Name) {
        throw 'broker did not create isolated networkless gateway mounts'
    }

    docker run -d --rm --pull=never --network $targetNetwork --name $gatewayName `
        --label org.artex.test=broker-go-transport --read-only --cap-drop=ALL `
        --security-opt=no-new-privileges:true --user 10001:10001 `
        --memory=128m --pids-limit=32 `
        --mount "type=volume,src=$($mountA[0].Name),dst=/run/artex-gateway" `
        $GatewayImage "--socket=$gatewaySocket" '--hostname=target.test' "--peer-ip=$targetIP" '--campaign=71' '--port=18080' | Out-Null
    Assert-Exit 'start Go gateway on broker-owned volume'
    $gatewayCreated = $true
    $socketReady = $false
    for ($i = 0; $i -lt 30; $i++) {
        docker exec $ownedA[0] /bin/sh -c "test -S $gatewaySocket" 2>$null
        if ($LASTEXITCODE -eq 0) { $socketReady = $true; break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $socketReady) { throw 'Go gateway socket did not appear in broker sandbox' }
    docker exec $ownedB[0] /bin/sh -c "test ! -S $gatewaySocket"
    Assert-Exit 'deny second campaign access to first gateway socket'

    $client = @'
import socket, sys
path, ip = sys.argv[1:3]
def request(authority):
    conn = socket.socket(socket.AF_UNIX)
    conn.settimeout(5)
    conn.connect(path)
    conn.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
    header = b""
    while b"\r\n\r\n" not in header:
        part = conn.recv(4096)
        if not part: raise AssertionError("missing CONNECT response")
        header += part
    return conn, header.split(b"\r\n", 1)[0]
conn, status = request("target.test:18080")
assert b" 200 " in status, status
conn.sendall(b"GET / HTTP/1.1\r\nHost: target.test\r\nConnection: close\r\n\r\n")
response = b""
while b"\r\n\r\n" not in response:
    part = conn.recv(4096)
    if not part: raise AssertionError("missing target response")
    response += part
assert b" 200 OK" in response.split(b"\r\n", 1)[0], response[:100]
conn.close()
for authority in ("other.test:18080", f"{ip}:18080"):
    conn, status = request(authority)
    assert b" 403 " in status, (authority, status)
    conn.close()
print("BROKER_GATEWAY_OK")
'@
    $result = docker exec $ownedA[0] /usr/local/bin/python3 -c $client $gatewaySocket $targetIP
    Assert-Exit 'check Go policy through broker-owned socket'
    if ($result -ne 'BROKER_GATEWAY_OK') { throw "unexpected Go gateway result: $result" }
    docker exec $ownedA[0] curl --silent --noproxy '*' --max-time 2 --output /dev/null "http://${targetIP}:18080/" 2>$null
    if ($LASTEXITCODE -eq 0) { throw 'networkless sandbox reached synthetic target directly' }
    Write-Output 'BROKER POLICY FIXTURE ONLY: broker-owned socket allowed approved Go CONNECT, rejected unapproved hosts and direct IP, and isolated the second campaign.'
} catch {
    $fixtureFailed = $true
    if ($brokerCreated) { docker logs --tail 40 $brokerName 2>$null }
    if ($gatewayCreated) { docker logs --tail 40 $gatewayName 2>$null }
    throw
} finally {
    if ($gatewayCreated) { docker rm -f -v $gatewayName 2>$null | Out-Null }
    if ($targetCreated) { docker rm -f -v $targetName 2>$null | Out-Null }
    foreach ($handle in $handles) {
        if ($brokerCreated) { try { Invoke-Broker 'DELETE' "/v1/sandboxes/$handle" | Out-Null } catch { $fixtureFailed = $true } }
    }
    if ($brokerCreated) { docker stop --time=80 $brokerName 2>$null | Out-Null }
    docker rm -f -v $brokerName 2>$null | Out-Null
    if ($networkCreated) { docker network rm $targetNetwork 2>$null | Out-Null }
    if ($volumeCreated -and -not $fixtureFailed) {
        docker volume rm $brokerVolume 2>$null | Out-Null
    } elseif ($volumeCreated) {
        Write-Warning "Preserved disposable broker journal volume $brokerVolume for authenticated recovery after test failure."
    }
}
