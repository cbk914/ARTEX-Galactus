param(
    [string]$RuntimeImage = 'artex:local',
    [string]$GatewayImage = 'artex-integration:gateway-db-fixture',
    [string]$ServiceImage = '',
    [string]$BrokerImage = ''
)

# Disposable database-backed policy fixture. No operational containers or volumes.
$ErrorActionPreference = 'Stop'
$suffix = [guid]::NewGuid().ToString('N').Substring(0, 12)
$network = "artex-db-gateway-net-$suffix"
$volume = "artex-db-gateway-socket-$suffix"
$secretVolume = "artex-db-gateway-secret-$suffix"
$postgres = "artex-db-gateway-pg-$suffix"
$target = "artex-db-gateway-target-$suffix"
$gateway = "artex-db-gateway-edge-$suffix"
$sandbox = "artex-db-gateway-client-$suffix"
$socket = '/run/artex-gateway/gateway.sock'
$brokerName = "artex-db-gateway-broker-$suffix"
$brokerVolume = "artex-db-gateway-control-$suffix"
$brokerSocket = '/run/artex-broker/broker.sock'
$brokerHandle = ''
$brokerHandleB = ''
$brokerSandboxB = ''
$brokerCreated = $false
$brokerVolumeCreated = $false
$brokerCleanupFailed = $false
$baseline = @()
$networkCreated = $false
$volumeCreated = $false
$secretVolumeCreated = $false
$containers = [System.Collections.Generic.List[string]]::new()
if ($BrokerImage -and -not $ServiceImage) { throw 'broker-backed fixture requires a service image' }

function Assert-Docker([string]$step) {
    if ($LASTEXITCODE -ne 0) { throw "$step failed (Docker exit $LASTEXITCODE)" }
}

function Set-TestGatewayCredential([string]$value) {
    docker run --rm --pull=never --network none --read-only --cap-drop=ALL --cap-add=CHOWN `
        --security-opt=no-new-privileges:true --user 0:0 `
        --mount "type=volume,src=$secretVolume,dst=/run/artex-secrets" `
        -e ARTEX_TEST_DSN=$value --entrypoint /bin/sh $RuntimeImage -c `
        'chown 0:0 /run/artex-secrets && chmod 0700 /run/artex-secrets && if test -f /run/artex-secrets/gateway-dsn; then chown 0:0 /run/artex-secrets/gateway-dsn && chmod 0600 /run/artex-secrets/gateway-dsn; fi && printf %s "$ARTEX_TEST_DSN" > /run/artex-secrets/gateway-dsn && chmod 0400 /run/artex-secrets/gateway-dsn && chown 10001:10001 /run/artex-secrets/gateway-dsn /run/artex-secrets'
    Assert-Docker 'prepare synthetic private credential file'
}

function Assert-ServiceRoleDenied([string]$value, [string]$probeName) {
    Set-TestGatewayCredential $value
    docker run -d --pull=never --network $network --name $probeName `
        --label org.artex.test=db-gateway-policy --read-only --cap-drop=ALL `
        --security-opt=no-new-privileges:true --user 10001:10001 `
        --memory=256m --pids-limit=64 `
        --mount "type=volume,src=$volume,dst=/run/artex-gateway" `
        --mount "type=volume,src=$secretVolume,dst=/run/artex-secrets,readonly" `
        $ServiceImage "--campaign=$campaignID" "--socket=$socket" | Out-Null
    Assert-Docker 'start overprivileged gateway denial probe'
    $containers.Add($probeName)
    $roleDenied = $false
    for ($i = 0; $i -lt 20; $i++) {
        $probeInfo = @(docker inspect $probeName | ConvertFrom-Json)[0]
        if (-not $probeInfo.State.Running) {
            $roleDenied = $probeInfo.State.ExitCode -eq 1
            break
        }
        Start-Sleep -Milliseconds 100
    }
    if (-not $roleDenied) { throw 'gateway accepted an overprivileged database role' }
    docker rm -f -v $probeName | Out-Null
    Assert-Docker 'remove overprivileged gateway probe'
    [void]$containers.Remove($probeName)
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
    Assert-Docker "broker $method $path"
    return $result
}

try {
    $images = @($RuntimeImage, $GatewayImage, 'postgres:16-alpine')
    if ($ServiceImage) { $images += $ServiceImage }
    if ($BrokerImage) { $images += $BrokerImage }
    docker image inspect $images | Out-Null
    Assert-Docker 'inspect local fixture images'
    docker network create --internal --label org.artex.test=db-gateway-policy $network | Out-Null
    Assert-Docker 'create private fixture network'
    $networkCreated = $true
    if (-not $BrokerImage) {
        docker volume create --label org.artex.test=db-gateway-policy $volume | Out-Null
        Assert-Docker 'create private socket volume'
        $volumeCreated = $true
        docker run --rm --pull=never --network none --read-only --cap-drop=ALL --cap-add=CHOWN `
            --security-opt=no-new-privileges:true --user 0:0 `
            --mount "type=volume,src=$volume,dst=/run/artex-gateway" `
            --entrypoint /bin/sh $RuntimeImage -c 'chmod 0700 /run/artex-gateway && chown 10001:10001 /run/artex-gateway'
        Assert-Docker 'prepare private socket directory'
    }

    docker run -d --rm --pull=never --network $network --name $postgres `
        --label org.artex.test=db-gateway-policy --memory=512m --pids-limit=128 `
        --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,size=256m `
        -e POSTGRES_PASSWORD=fixture -e POSTGRES_DB=artex_gateway_fixture postgres:16-alpine | Out-Null
    Assert-Docker 'start disposable PostgreSQL'
    $containers.Add($postgres)
    $ready = $false
    for ($i = 0; $i -lt 40; $i++) {
        docker exec $postgres pg_isready -U postgres -d artex_gateway_fixture 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Milliseconds 250
    }
    if (-not $ready) { throw 'disposable PostgreSQL did not become ready' }

    docker run -d --rm --pull=never --network $network --network-alias target.test --name $target `
        --label org.artex.test=db-gateway-policy --read-only --cap-drop=ALL `
        --security-opt=no-new-privileges:true --user 10001:10001 `
        --memory=128m --pids-limit=32 --tmpfs /tmp:rw,nosuid,nodev,size=16m `
        --tmpfs /app/data:rw,nosuid,nodev,noexec,size=1m `
        --tmpfs /app/keys:rw,nosuid,nodev,noexec,size=1m `
        --entrypoint /usr/local/bin/python3 $RuntimeImage -m http.server 18080 --bind 0.0.0.0 | Out-Null
    Assert-Docker 'start synthetic target'
    $containers.Add($target)
    $targetReady = $false
    for ($i = 0; $i -lt 30; $i++) {
        docker exec $target /usr/local/bin/python3 -c 'import urllib.request; urllib.request.urlopen("http://127.0.0.1:18080/", timeout=1).close()' 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $targetReady = $true; break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $targetReady) { throw 'synthetic target did not become ready' }
    $targetInfo = @(docker inspect $target | ConvertFrom-Json)[0]
    $targetIP = [string]$targetInfo.NetworkSettings.Networks.PSObject.Properties[$network].Value.IPAddress
    if (-not $targetIP) { throw 'synthetic target has no IP' }
    $dsn = "postgres://postgres:fixture@${postgres}:5432/artex_gateway_fixture?sslmode=disable"

    $seed = docker run --rm --pull=never --network $network --read-only --cap-drop=ALL `
        --security-opt=no-new-privileges:true --user 10001:10001 --memory=256m --pids-limit=64 `
        -e ARTEX_PG_DSN=$dsn $GatewayImage --action=seed "--peer-ip=$targetIP"
    Assert-Docker 'seed operator decisions in disposable database'
    $parts = @($seed.Trim() -split ' ')
    if ($parts.Count -ne 2) { throw "unexpected seed response: $seed" }
    $campaignID = [long]$parts[0]
    $hostRuleID = [long]$parts[1]
    if ($campaignID -le 0 -or $hostRuleID -le 0) { throw 'invalid synthetic decision identifiers' }
	$gatewayRole = "artex_gateway_$campaignID"
	$roleSQL = "REVOKE ALL ON DATABASE artex_gateway_fixture FROM PUBLIC; CREATE ROLE $gatewayRole LOGIN PASSWORD 'fixture'; GRANT CONNECT ON DATABASE artex_gateway_fixture TO $gatewayRole; GRANT USAGE ON SCHEMA public TO $gatewayRole; GRANT SELECT (id,deleted_at) ON tasks TO $gatewayRole; GRANT SELECT ON campaign_network_rules,campaign_network_rule_revocations TO $gatewayRole; GRANT INSERT ON campaign_network_denials TO $gatewayRole; GRANT USAGE ON SEQUENCE campaign_network_denials_id_seq TO $gatewayRole;"
	docker exec $postgres psql -U postgres -d artex_gateway_fixture -v ON_ERROR_STOP=1 -c $roleSQL | Out-Null
	Assert-Docker 'create restricted disposable gateway role'
	$gatewayDSN = "postgres://${gatewayRole}:fixture@${postgres}:5432/artex_gateway_fixture?sslmode=disable"
	$roleCheck = docker run --rm --pull=never --network $network --read-only --cap-drop=ALL `
	    --security-opt=no-new-privileges:true --user 10001:10001 --memory=256m --pids-limit=64 `
	    -e ARTEX_PG_DSN=$gatewayDSN $GatewayImage --action=privileges "--campaign=$campaignID"
	Assert-Docker 'verify gateway database role privileges'
	if ($roleCheck -ne 'ROLE_OK') { throw "unexpected gateway role check: $roleCheck" }
	if ($BrokerImage) {
	    $sandboxDigest = docker image inspect $RuntimeImage --format '{{.Id}}'
	    Assert-Docker 'inspect broker sandbox image digest'
	    $baseline = @(docker ps -a --filter label=org.artex.sandbox.token --format '{{.ID}}')
	    docker volume create --label org.artex.test=db-gateway-policy $brokerVolume | Out-Null
	    Assert-Docker 'create disposable broker control volume'
	    $brokerVolumeCreated = $true
	    docker run -d --pull=never --name $brokerName --network none `
	        --label org.artex.test=db-gateway-policy --read-only --cap-drop=ALL `
	        --security-opt=no-new-privileges:true --memory=512m --pids-limit=64 --user 0:0 `
	        --mount 'type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock' `
	        --mount "type=volume,src=$brokerVolume,dst=/run/artex-broker" `
	        --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m `
	        --env DOCKER_HOST=unix:///var/run/docker.sock `
	        $BrokerImage --docker-path=/usr/local/bin/docker --image=$sandboxDigest --socket=$brokerSocket | Out-Null
	    Assert-Docker 'start disposable gateway-volume broker'
	    $brokerCreated = $true
	    $brokerReady = $false
	    for ($i = 0; $i -lt 30; $i++) {
	        docker run --rm --pull=never --network none --user 0:0 `
	            --mount "type=volume,src=$brokerVolume,dst=/run/artex-broker" `
	            --tmpfs /app/data:rw,nosuid,nodev,noexec,size=1m `
	            --tmpfs /app/keys:rw,nosuid,nodev,noexec,size=1m `
	            --entrypoint /bin/sh $RuntimeImage -c "test -S $brokerSocket" 2>$null
	        if ($LASTEXITCODE -eq 0) { $brokerReady = $true; break }
	        Start-Sleep -Milliseconds 200
	    }
	    if (-not $brokerReady) { throw 'disposable broker socket did not appear' }
	    $createBody = @{ campaign_id = $campaignID } | ConvertTo-Json -Compress
	    $brokerHandle = (Invoke-Broker 'POST' '/v1/sandboxes' $createBody | ConvertFrom-Json).handle
	    if (-not $brokerHandle) { throw 'broker returned no campaign handle' }
	    $owned = @(docker ps -a --filter label=org.artex.sandbox.token --format '{{.ID}}' | Where-Object { $_ -and $_ -notin $baseline })
	    if ($owned.Count -ne 1) { throw 'broker sandbox was not uniquely identified' }
	    $sandbox = $owned[0]
	    $ownedInfo = @(docker inspect $sandbox | ConvertFrom-Json)[0]
	    $ownedMount = @($ownedInfo.Mounts | Where-Object Destination -eq '/run/artex-gateway')
	    if ($ownedInfo.HostConfig.NetworkMode -ne 'none' -or $ownedMount.Count -ne 1 -or
	        $ownedMount[0].Type -ne 'volume' -or $ownedMount[0].RW) {
	        throw 'broker did not attest a private read-only gateway volume'
	    }
	    $volume = [string]$ownedMount[0].Name
	    $otherBody = @{ campaign_id = ($campaignID + 100000) } | ConvertTo-Json -Compress
	    $brokerHandleB = (Invoke-Broker 'POST' '/v1/sandboxes' $otherBody | ConvertFrom-Json).handle
	    if (-not $brokerHandleB) { throw 'broker returned no second campaign handle' }
	    $otherOwned = @(docker ps -a --filter label=org.artex.sandbox.token --format '{{.ID}}' | Where-Object { $_ -and $_ -notin $baseline -and $_ -ne $sandbox })
	    if ($otherOwned.Count -ne 1) { throw 'second broker sandbox was not uniquely identified' }
	    $brokerSandboxB = $otherOwned[0]
	    $otherInfo = @(docker inspect $brokerSandboxB | ConvertFrom-Json)[0]
	    $otherMount = @($otherInfo.Mounts | Where-Object Destination -eq '/run/artex-gateway')
	    if ($otherInfo.HostConfig.NetworkMode -ne 'none' -or $otherMount.Count -ne 1 -or
	        $otherMount[0].Name -eq $volume -or $otherMount[0].RW) {
	        throw 'second campaign received the first gateway volume'
	    }
	}
	if ($ServiceImage) {
	    docker volume create --label org.artex.test=db-gateway-policy $secretVolume | Out-Null
	    Assert-Docker 'create private credential volume'
	    $secretVolumeCreated = $true
	    Assert-ServiceRoleDenied $dsn "$gateway-admin-rejected"
	    docker exec $postgres psql -U postgres -d artex_gateway_fixture -v ON_ERROR_STOP=1 `
	        -c "GRANT UPDATE ON campaign_network_rules TO $gatewayRole" | Out-Null
	    Assert-Docker 'grant synthetic excessive policy write'
	    Assert-ServiceRoleDenied $gatewayDSN "$gateway-policy-write-rejected"
	    docker exec $postgres psql -U postgres -d artex_gateway_fixture -v ON_ERROR_STOP=1 `
	        -c "REVOKE UPDATE ON campaign_network_rules FROM $gatewayRole" | Out-Null
	    Assert-Docker 'remove synthetic excessive policy write'
	    docker exec $postgres psql -U postgres -d artex_gateway_fixture -v ON_ERROR_STOP=1 `
	        -c "GRANT SELECT ON tasks TO $gatewayRole" | Out-Null
	    Assert-Docker 'grant synthetic excessive task read'
	    Assert-ServiceRoleDenied $gatewayDSN "$gateway-task-read-rejected"
	    docker exec $postgres psql -U postgres -d artex_gateway_fixture -v ON_ERROR_STOP=1 `
	        -c "REVOKE SELECT ON tasks FROM $gatewayRole; GRANT SELECT (id,deleted_at) ON tasks TO $gatewayRole" | Out-Null
	    Assert-Docker 'remove synthetic excessive task read'
	    docker exec $postgres psql -U postgres -d artex_gateway_fixture -v ON_ERROR_STOP=1 `
	        -c "GRANT TEMP ON DATABASE artex_gateway_fixture TO $gatewayRole" | Out-Null
	    Assert-Docker 'grant synthetic temporary-table privilege'
	    Assert-ServiceRoleDenied $gatewayDSN "$gateway-temp-rejected"
	    docker exec $postgres psql -U postgres -d artex_gateway_fixture -v ON_ERROR_STOP=1 `
	        -c "REVOKE TEMP ON DATABASE artex_gateway_fixture FROM $gatewayRole" | Out-Null
	    Assert-Docker 'remove synthetic temporary-table privilege'
	    Set-TestGatewayCredential $gatewayDSN
	}

    $gatewayArgs = @('run', '-d', '--rm', '--pull=never', '--network', $network,
        '--name', $gateway, '--label', 'org.artex.test=db-gateway-policy',
        '--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges:true',
        '--user', '10001:10001', '--memory=256m', '--pids-limit=64',
        '--mount', "type=volume,src=$volume,dst=/run/artex-gateway")
    if ($ServiceImage) {
        $gatewayArgs += @('--mount', "type=volume,src=$secretVolume,dst=/run/artex-secrets,readonly",
            $ServiceImage, "--campaign=$campaignID", "--socket=$socket")
    } else {
        $gatewayArgs += @('-e', "ARTEX_PG_DSN=$gatewayDSN", $GatewayImage,
            "--campaign=$campaignID", "--socket=$socket")
    }
    docker @gatewayArgs | Out-Null
    Assert-Docker 'start database-backed Go gateway'
    $containers.Add($gateway)
    if (-not $BrokerImage) {
        docker run -d --rm --pull=never --network none --name $sandbox `
            --label org.artex.test=db-gateway-policy --read-only --cap-drop=ALL `
            --security-opt=no-new-privileges:true --user 10001:10001 `
            --memory=128m --pids-limit=32 `
            --mount "type=volume,src=$volume,dst=/run/artex-gateway,readonly" `
            --tmpfs /tmp:rw,nosuid,nodev,size=16m `
            --tmpfs /app/data:rw,nosuid,nodev,noexec,size=1m `
            --tmpfs /app/keys:rw,nosuid,nodev,noexec,size=1m `
            --entrypoint /bin/sh $RuntimeImage -c 'sleep 120' | Out-Null
        Assert-Docker 'start networkless client sandbox'
        $containers.Add($sandbox)
    }
    $sandboxInfo = @(docker inspect $sandbox | ConvertFrom-Json)[0]
    $socketMounts = @($sandboxInfo.Mounts | Where-Object Destination -eq '/run/artex-gateway')
    if ($sandboxInfo.HostConfig.NetworkMode -ne 'none' -or $socketMounts.Count -ne 1 -or
        $socketMounts[0].Type -ne 'volume' -or $socketMounts[0].RW -or $socketMounts[0].Name -ne $volume -or
        @($sandboxInfo.Mounts | Where-Object { $_.Type -ne 'tmpfs' -and $_.Destination -ne '/run/artex-gateway' -and
            (-not $BrokerImage -or $_.Destination -ne '/campaign/main/uploads') }).Count -ne 0) {
        throw 'client sandbox has an unexpected network or mount'
    }
    if ($BrokerImage) {
        $uploadMounts = @($sandboxInfo.Mounts | Where-Object Destination -eq '/campaign/main/uploads')
        if ($uploadMounts.Count -ne 1 -or $uploadMounts[0].RW) {
            throw 'broker sandbox upload mount is missing or writable'
        }
    }
    $socketReady = $false
    for ($i = 0; $i -lt 30; $i++) {
        docker exec $sandbox /bin/sh -c "test -S $socket" 2>$null
        if ($LASTEXITCODE -eq 0) { $socketReady = $true; break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $socketReady) { throw 'database-backed gateway socket did not appear' }
    if ($BrokerImage) {
        docker exec $brokerSandboxB /bin/sh -c "test ! -S $socket"
        Assert-Docker 'deny second broker campaign access to first gateway socket'
    }

    $client = @'
import socket, sys
path, ip, pg, mode = sys.argv[1:5]
def connect(authority):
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
if mode == "before":
    conn, status = connect("target.test:18080")
    assert b" 200 " in status, status
    conn.sendall(b"GET / HTTP/1.1\r\nHost: target.test\r\nConnection: close\r\n\r\n")
    response = b""
    while b"\r\n\r\n" not in response:
        part = conn.recv(4096)
        if not part: raise AssertionError("missing target response")
        response += part
    assert b" 200 OK" in response.split(b"\r\n", 1)[0], response[:100]
    conn.close()
    for authority in (f"{ip}:18080", "other.test:18080", f"{pg}:5432"):
        conn, status = connect(authority)
        assert b" 403 " in status, (authority, status)
        conn.close()
else:
    conn, status = connect("target.test:18080")
    assert b" 403 " in status, status
    conn.close()
print("DB_GATEWAY_" + mode.upper() + "_OK")
'@
    $before = docker exec $sandbox /usr/local/bin/python3 -c $client $socket $targetIP $postgres before
    Assert-Docker 'check approved and denied CONNECT before revocation'
    if ($before -ne 'DB_GATEWAY_BEFORE_OK') { throw "unexpected initial gateway result: $before" }
    docker exec $sandbox curl --silent --noproxy '*' --max-time 2 --output /dev/null "http://${targetIP}:18080/" 2>$null
    if ($LASTEXITCODE -eq 0) { throw 'networkless client reached target directly' }

    $revoked = docker run --rm --pull=never --network $network --read-only --cap-drop=ALL `
        --security-opt=no-new-privileges:true --user 10001:10001 --memory=256m --pids-limit=64 `
        -e ARTEX_PG_DSN=$dsn $GatewayImage --action=revoke "--campaign=$campaignID" "--rule=$hostRuleID"
    Assert-Docker 'revoke synthetic hostname authorization'
    if ($revoked -ne 'REVOKED') { throw "unexpected revocation result: $revoked" }
    $after = docker exec $sandbox /usr/local/bin/python3 -c $client $socket $targetIP $postgres after
    Assert-Docker 'deny new CONNECT after revocation'
    if ($after -ne 'DB_GATEWAY_AFTER_OK') { throw "unexpected revoked gateway result: $after" }
    $audited = docker run --rm --pull=never --network $network --read-only --cap-drop=ALL `
        --security-opt=no-new-privileges:true --user 10001:10001 --memory=256m --pids-limit=64 `
        -e ARTEX_PG_DSN=$dsn $GatewayImage --action=audit "--campaign=$campaignID"
    Assert-Docker 'read persisted denial audit'
    if ([int]$audited -lt 1) { throw 'revoked CONNECT did not persist its denial audit' }
    docker stop --time=1 $postgres 2>$null | Out-Null
    Assert-Docker 'stop disposable PostgreSQL for policy outage check'
    $outage = docker exec $sandbox /usr/local/bin/python3 -c $client $socket $targetIP $postgres after
    Assert-Docker 'deny CONNECT while policy database is unavailable'
    if ($outage -ne 'DB_GATEWAY_AFTER_OK') { throw "unexpected policy outage result: $outage" }
    if ($BrokerImage) {
        Write-Output 'BROKER DATABASE GATEWAY FIXTURE ONLY: broker-owned private socket isolated two campaigns; admin and policy-writer roles rejected; approved CONNECT passed; unauthorized destinations, revocation and database outage denied.'
    } elseif ($ServiceImage) {
        Write-Output 'DATABASE GATEWAY SERVICE FIXTURE ONLY: admin and policy-writer roles rejected; private credential file accepted; approved Go CONNECT succeeded; direct IP, other hostname and PostgreSQL endpoint failed; revocation produced a denial row; policy-database outage denied a new connection.'
    } else {
        Write-Output 'DATABASE POLICY FIXTURE ONLY: restricted gateway role passed; approved Go CONNECT succeeded; direct IP, other hostname and PostgreSQL endpoint failed; revocation produced a denial row; policy-database outage denied a new connection.'
    }
} finally {
    foreach ($name in $containers) { docker rm -f -v $name 2>$null | Out-Null }
    if ($brokerHandleB -and $brokerCreated) {
        try { Invoke-Broker 'DELETE' "/v1/sandboxes/$brokerHandleB" | Out-Null } catch { $brokerCleanupFailed = $true }
    }
    if ($brokerHandle -and $brokerCreated) {
        try { Invoke-Broker 'DELETE' "/v1/sandboxes/$brokerHandle" | Out-Null } catch { $brokerCleanupFailed = $true }
    }
    if ($brokerCreated) {
        docker stop --time=80 $brokerName 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { $brokerCleanupFailed = $true }
        $remainingOwned = @(docker ps -a --filter label=org.artex.sandbox.token --format '{{.ID}}' |
            Where-Object { $_ -and $_ -notin $baseline })
        if ($LASTEXITCODE -ne 0 -or $remainingOwned.Count -ne 0) { $brokerCleanupFailed = $true }
    }
    docker rm -f -v $brokerName 2>$null | Out-Null
    if ($brokerVolumeCreated -and -not $brokerCleanupFailed) {
        docker volume rm $brokerVolume 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { $brokerCleanupFailed = $true }
    } elseif ($brokerVolumeCreated) {
        Write-Warning "Preserved disposable broker journal volume $brokerVolume for authenticated recovery after cleanup failure."
    }
    if ($secretVolumeCreated) { docker volume rm $secretVolume 2>$null | Out-Null }
    if ($volumeCreated) { docker volume rm $volume 2>$null | Out-Null }
    if ($networkCreated) { docker network rm $network 2>$null | Out-Null }
}
if ($brokerCleanupFailed) { throw 'broker fixture cleanup was not verified; inspect the preserved disposable journal volume' }
