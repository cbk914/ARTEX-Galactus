param(
    [string]$Image = 'artex:local'
)

# Diagnostic for a proposed topology, not an enforcement acceptance test.
# It uses only a synthetic service bound to a disposable bridge gateway.
$ErrorActionPreference = 'Stop'
$suffix = [guid]::NewGuid().ToString('N').Substring(0, 12)
$network = "artex-host-gateway-test-$suffix"
$fixture = "artex-host-fixture-$suffix"
$port = 38081
$networkCreated = $false
$fixtureCreated = $false

function Assert-DockerSuccess([string]$step) {
    if ($LASTEXITCODE -ne 0) { throw "$step failed (docker exit $LASTEXITCODE)" }
}

try {
    docker image inspect $Image | Out-Null
    Assert-DockerSuccess 'inspect local image'
    docker network create --internal --label org.artex.test=host-gateway-reachability $network | Out-Null
    Assert-DockerSuccess 'create disposable internal network'
    $networkCreated = $true
    $info = @(docker network inspect $network | ConvertFrom-Json)[0]
    if (-not $info.Internal) { throw 'disposable network is not internal' }
    $gateway = [string]$info.IPAM.Config[0].Gateway
    if (-not $gateway) { throw 'internal network has no gateway address' }

    docker run -d --rm --pull=never --network host --name $fixture `
        --label org.artex.test=host-gateway-reachability `
        --read-only --cap-drop=ALL --security-opt=no-new-privileges:true `
        --user 10001:10001 --memory=128m --pids-limit=32 `
        --tmpfs /tmp:rw,nosuid,nodev,size=16m `
        --tmpfs /app/data:rw,nosuid,nodev,noexec,size=1m `
        --tmpfs /app/keys:rw,nosuid,nodev,noexec,size=1m `
        --entrypoint /usr/local/bin/python3 $Image -m http.server $port --bind $gateway | Out-Null
    Assert-DockerSuccess 'start synthetic host-gateway service'
    $fixtureCreated = $true
    $ready = $false
    for ($i = 0; $i -lt 15; $i++) {
        docker exec $fixture curl --silent --noproxy '*' --max-time 1 --output /dev/null "http://${gateway}:$port/" 2>$null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $ready) { throw 'synthetic host-gateway service did not become reachable; probe is inconclusive' }

    $status = docker run --rm --pull=never --network $network `
        --read-only --cap-drop=ALL --security-opt=no-new-privileges:true `
        --user 10001:10001 --memory=128m --pids-limit=32 `
        --tmpfs /tmp:rw,nosuid,nodev,size=16m `
        --tmpfs /app/data:rw,nosuid,nodev,noexec,size=1m `
        --tmpfs /app/keys:rw,nosuid,nodev,noexec,size=1m `
        --entrypoint curl $Image --silent --show-error --noproxy '*' --max-time 4 `
        --output /dev/null --write-out '%{http_code}' "http://${gateway}:$port/"
    Assert-DockerSuccess 'probe sandbox-to-host-gateway access'
    if ($status -ne '200') { throw "unexpected synthetic host-gateway response: $status" }
    Write-Output 'CONFIRMED: an internal-network sandbox reached a synthetic service bound to the Docker host bridge gateway.'
} finally {
    if ($fixtureCreated) { docker rm -f -v $fixture 2>$null | Out-Null }
    if ($networkCreated) { docker network rm $network 2>$null | Out-Null }
}
