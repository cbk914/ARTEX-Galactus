param(
    [string]$Image = 'artex:local'
)

# Topology fixture only: the gateway uses a fixed synthetic target, not the
# networkpolicy evaluator. No ARTEX executor is connected to this transport.
$ErrorActionPreference = 'Stop'
$suffix = [guid]::NewGuid().ToString('N').Substring(0, 12)
$network = "artex-gateway-target-test-$suffix"
$volume = "artex-gateway-socket-test-$suffix"
$target = "artex-target-test-$suffix"
$gateway = "artex-gateway-test-$suffix"
$sandbox = "artex-sandbox-test-$suffix"
$socket = '/run/artex-gateway/gateway.sock'
$networkCreated = $false
$volumeCreated = $false
$containers = [System.Collections.Generic.List[string]]::new()

function Assert-DockerSuccess([string]$step) {
    if ($LASTEXITCODE -ne 0) { throw "$step failed (docker exit $LASTEXITCODE)" }
}

try {
    docker image inspect $Image | Out-Null
    Assert-DockerSuccess 'inspect local image'
    docker network create --internal --label org.artex.test=unix-gateway-topology $network | Out-Null
    Assert-DockerSuccess 'create disposable target network'
    $networkCreated = $true
    docker volume create --label org.artex.test=unix-gateway-topology $volume | Out-Null
    Assert-DockerSuccess 'create disposable socket volume'
    $volumeCreated = $true
    docker run --rm --pull=never --network none --user 0:0 `
        --mount "type=volume,src=$volume,dst=/run/artex-gateway" `
        --entrypoint /bin/sh $Image -c 'chown 10001:10001 /run/artex-gateway && chmod 0700 /run/artex-gateway'
    Assert-DockerSuccess 'set private socket volume ownership'

    docker run -d --rm --pull=never --network $network --name $target `
        --label org.artex.test=unix-gateway-topology `
        --read-only --cap-drop=ALL --security-opt=no-new-privileges:true `
        --user 10001:10001 --memory=128m --pids-limit=32 `
        --tmpfs /tmp:rw,nosuid,nodev,size=16m `
        --tmpfs /app/data:rw,nosuid,nodev,noexec,size=1m `
        --tmpfs /app/keys:rw,nosuid,nodev,noexec,size=1m `
        --entrypoint /usr/local/bin/python3 $Image -m http.server 18080 --bind 0.0.0.0 | Out-Null
    Assert-DockerSuccess 'start synthetic target'
    $containers.Add($target)

    $gatewayPy = @'
import os
import socket
import urllib.request

path = "/run/artex-gateway/gateway.sock"
listener = socket.socket(socket.AF_UNIX)
listener.bind(path)
os.chmod(path, 0o600)
listener.listen(4)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
while True:
    connection, _ = listener.accept()
    with connection:
        request = connection.recv(8192)
        if not request.startswith(b"GET / HTTP/1.1"):
            connection.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            continue
        try:
            with opener.open("http://TARGET_NAME:18080/", timeout=3) as response:
                if response.status != 200:
                    raise ValueError("synthetic target did not respond")
            body = b"TARGET_OK"
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n" + body)
        except Exception:
            connection.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
'@
    $gatewayPy = $gatewayPy.Replace('TARGET_NAME', $target)
    docker run -d --rm --pull=never --network $network --name $gateway `
        --label org.artex.test=unix-gateway-topology `
        --read-only --cap-drop=ALL --security-opt=no-new-privileges:true `
        --user 10001:10001 --memory=128m --pids-limit=32 `
        --mount "type=volume,src=$volume,dst=/run/artex-gateway" `
        --tmpfs /tmp:rw,nosuid,nodev,size=16m `
        --tmpfs /app/data:rw,nosuid,nodev,noexec,size=1m `
        --tmpfs /app/keys:rw,nosuid,nodev,noexec,size=1m `
        --entrypoint /usr/local/bin/python3 $Image -c $gatewayPy | Out-Null
    Assert-DockerSuccess 'start synthetic Unix gateway'
    $containers.Add($gateway)

    docker run -d --rm --pull=never --network none --name $sandbox `
        --label org.artex.test=unix-gateway-topology `
        --read-only --cap-drop=ALL --security-opt=no-new-privileges:true `
        --user 10001:10001 --memory=128m --pids-limit=32 `
        --mount "type=volume,src=$volume,dst=/run/artex-gateway,readonly" `
        --tmpfs /tmp:rw,nosuid,nodev,size=16m `
        --tmpfs /app/data:rw,nosuid,nodev,noexec,size=1m `
        --tmpfs /app/keys:rw,nosuid,nodev,noexec,size=1m `
        --entrypoint /bin/sh $Image -c 'sleep 120' | Out-Null
    Assert-DockerSuccess 'start networkless sandbox'
    $containers.Add($sandbox)
    $sandboxInfo = @(docker inspect $sandbox | ConvertFrom-Json)[0]
    if ($sandboxInfo.HostConfig.NetworkMode -ne 'none' -or
        @($sandboxInfo.Mounts | Where-Object { $_.Type -ne 'tmpfs' -and ($_.Destination -ne '/run/artex-gateway' -or $_.RW) }).Count -ne 0) {
        throw 'sandbox has unexpected network or writable mount'
    }
    $ready = $false
    for ($i = 0; $i -lt 15; $i++) {
        docker exec $sandbox /bin/sh -c "test -S $socket" 2>$null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $ready) { throw 'gateway socket did not appear in the networkless sandbox' }
    $result = docker exec $sandbox curl --silent --show-error --fail --unix-socket $socket `
        --max-time 5 'http://gateway/'
    Assert-DockerSuccess 'request synthetic target through Unix gateway'
    if ($result -ne 'TARGET_OK') { throw "unexpected synthetic gateway result: $result" }
    $targetInfo = @(docker inspect $target | ConvertFrom-Json)[0]
    $targetIP = [string]$targetInfo.NetworkSettings.Networks.PSObject.Properties[$network].Value.IPAddress
    if (-not $targetIP) { throw 'synthetic target has no address' }
    docker exec $sandbox curl --silent --noproxy '*' --max-time 2 --output /dev/null "http://${targetIP}:18080/" 2>$null
    if ($LASTEXITCODE -eq 0) { throw 'networkless sandbox reached the target directly' }
    Write-Output 'TOPOLOGY ONLY: a networkless sandbox used a read-only Unix socket to reach a synthetic target through a separate gateway; direct target access failed.'
} finally {
    foreach ($name in $containers) { docker rm -f -v $name 2>$null | Out-Null }
    if ($volumeCreated) { docker volume rm $volume 2>$null | Out-Null }
    if ($networkCreated) { docker network rm $network 2>$null | Out-Null }
}
