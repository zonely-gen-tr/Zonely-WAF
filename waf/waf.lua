local cjson = require "cjson.safe"
local http = require "resty.http"
local limit_req = require "resty.limit.req"

local _M = {}
local cache = ngx.shared.waf_cache

local function env(name, default)
    local val = os.getenv(name)
    if not val or val == "" then return default end
    return val
end

local function normalize_domain(host)
    host = (host or ""):lower()
    host = host:gsub("^www%.", "")
    host = host:gsub("[^a-z0-9%.%-]", "")
    host = host:gsub("%.+$", "")
    return host
end

local function default_settings()
    return {
        loading = {
            enabled = true,
            title = "Security check in progress",
            message = "We are analyzing the traffic and you will be redirected shortly.",
            subtitle = "This should only take a moment.",
            logo_url = "",
            bg_color = "#ffffff",
            text_color = "#0b1220",
            accent_color = "#1b66ff",
            show_spinner = true
        },
        protections = {
            l7_ddos = true,
            bot_filter = true,
            rate_limit = true,
            js_challenge = true
        },
        routing = { proxy_port = "" },
notifications = { discord_webhook = "", discord_interval = "120" },
    }
end

local function bypass_reason(uri, args)
    
  if not uri then return nil end
  -- ADMIN BYPASS
  if uri:find("admin%.php") then
    return "admin"
  end
  -- Assets
  if uri:find("^/Files/Assets/") or uri == "/Files/Assets" or uri == "/Files/Assets/" then
    return "assets"
  end

  -- Plesk license
  if uri:find("^/plesklicense") then
    return "license"
  end

  -- License API (more specific before generic /api/)
  if uri == "/api/license" or uri == "/api/license/" or uri:find("^/api/license/") then
    return "license_api"
  end

  -- Generic API
  if uri:find("^/api/") then
    return "api"
  end

  -- Files/Api (handle both /Files/Api and /Files/Api/)
  if uri == "/Files/Api" or uri == "/Files/Api/" or uri:find("^/Files/Api/") then
    return "api"
  end
if uri == "/login" or uri == "/register" then
  return "auth"
end
  -- Google / auth routes
  if uri == "/google-router" or uri == "/google-router/" then
    return "api"
  end
  if uri == "/Files/Api/google-login.php" then
    return "api"
  end
 -- Launcher endpoints/files
  if uri == "/Files/Api/launchercontrollers.php" then return "api" end
  if uri == "/Files/Api/launcherservers.php" then return "api" end
  if uri == "/Files/Api/launcherupdates.php" then return "api" end
  if uri == "/Files/Launcher/ZonelyLauncher.exe" then return "api" end
  if uri:find("^/Files/Launcher/fonts/") then return "api" end

  -- Payments
  if uri == "/process" or uri:find("^/process/") then
    return "payment"
  end

  -- Language
  if uri == "/Files/mainlang.php" then
    return "lang"
  end

  -- ControllersAll special handling (query string is usually not in uri, so use args)
  if uri == "/Files/Controllers/ControllersAll.php" then
    local main = args and args.main or nil
    if type(main) == "table" then main = main[1] end
    if main then
      main = tostring(main):lower()
      if main == "login"
        or main == "register"
        or main == "supports"
        or main == "skin"
        or main == "duets"
        or main == "products"
        or main == "auctions"
        or main == "servers"
        or main == "rewarddistribute"
        or main == "credits"
	or main == "botsettings"
	or main == "buys"
or main == "licenses"
or main == "zonely"
      then
        return "api"
      end
    end
  end
  if uri:find('^/Files/Src/MVC/Http/Endpoints/') then return 'api' end
  -- Internal endpoints
  if uri:find("^/__waf_challenge") then return "internal" end
  if uri:find("^/__waf_health") then return "internal" end
  if uri:find("^/__zonely_meta") then return "internal" end

  return nil
end

-- ZONELY_IP_TRUST_FINAL
-- Trust visitor IP headers only from recognized Cloudflare peers.
local function client_ip()
    local peer=ngx.var.http_x_real_ip or ngx.var.remote_addr or "0.0.0.0"

    if ngx.var.zonely_cf_edge~="1" then
        return peer
    end

    local ip=ngx.var.http_cf_connecting_ip

    if type(ip)~="string"
       or #ip<3 or #ip>45
       or ip:find("[^%x%.:]")
       or not ip:find("[%.:]") then
        return peer
    end

    return ip
end

local function pass_ttl()
    local ttl = tonumber(env("WAF_PASS_TTL", "600")) or 600
    if ttl < 30 then ttl = 30 end
    if ttl > 86400 then ttl = 86400 end
    return ttl
end

local function ua_fingerprint(ua)
    local raw = ngx.sha1_bin((ua or "") .. "|" .. (ngx.var.http_accept_language or ""))
    return ngx.encode_base64(raw):gsub("[+/=]", "")
end

local function make_pass_token(ip, ua)
    local seed = table.concat({
        ngx.now(),
        ngx.var.connection or "",
        ngx.var.request_id or "",
        ip or "",
        ua or "",
        tostring(math.random())
    }, ":")
    return ngx.md5(seed .. tostring(ngx.now()))
end

local function store_pass_token(token, ip, ua)
    if not token or token == "" then return end
    cache:set("pass:" .. token, (ip or "") .. "|" .. ua_fingerprint(ua), pass_ttl())
end
local function has_valid_pass(ip, ua)
    local token = ngx.var.cookie_waf_pass
    if not token or token == "" then return false end
    local data = cache:get("pass:" .. token)
    if not data then return false end
    return data == ((ip or "") .. "|" .. ua_fingerprint(ua))
end




local function critical_path(raw)
    local p=(raw or ''):match('^[^?]*') or ''
    for _=1,3 do
        local d=ngx.unescape_uri(p)
        if d==p then break end
        p=d
    end

    p=p:lower():gsub('\\','/')

    if p:find('[%c]') or p:find('%z') then
        return true
    end

    if p:find('/../',1,true)
       or p:sub(1,3)=='../'
       or p:sub(-3)=='/..' then
        return true
    end

    local secrets={
        ['.env']=true,
        ['.git']=true,
        ['.svn']=true,
        ['.ssh']=true,
        ['.aws']=true,
        ['.htpasswd']=true,
        ['id_rsa']=true,
        ['id_ed25519']=true,
        ['.user.ini']=true
    }

    for part in p:gmatch('[^/]+') do
        if secrets[part] or part:sub(1,5)=='.env.' then
            return true
        end
    end

    if p:find('^/uploads/') or p:find('^/userfiles/') then
        local ext=p:match('%.([a-z0-9]+)$')
        if ext and ({
            php=true,php3=true,php4=true,php5=true,
            phtml=true,phar=true,cgi=true,pl=true,
            asp=true,aspx=true
        })[ext] then
            return true
        end
    end

    return false
end

local function mark_strike(host,ip)
    local k='v25:strike:'..ngx.md5(host..'|'..ip)
    cache:incr(k,1,0,60)
end

local function strike_count(host,ip)
    return cache:get('v25:strike:'..ngx.md5(host..'|'..ip)) or 0
end

local function public_static(uri)
    local p=(uri or ''):lower()

    if not (
       p:find('^/files/assets/')
       or p:find('^/images/')
       or p:find('^/assets/')
       or p:find('^/static/')
    ) then
        return false
    end

    local ext=p:match('%.([a-z0-9]+)$')
    return ext and ({
        png=true,jpg=true,jpeg=true,gif=true,
        webp=true,avif=true,svg=true,ico=true,
        css=true,js=true,woff=true,woff2=true
    })[ext] or false
end


-- ZONELY_V26_RISK: local heuristic scores; no external API
local function risk_scores(host,ip,ua)
    local bot,attack=90,96
    local strikes=math.min(
        tonumber(strike_count(host,ip)) or 0,6
    )
    if ua=='' then bot=bot-22 end
    if (ngx.var.http_accept or '')=='' then bot=bot-8 end
    if #ua>350 then bot=bot-20 end

    bot=bot-strikes*11
    attack=attack-strikes*14

    return math.max(1,math.min(99,bot)),
           math.max(1,math.min(99,attack))
end

local function virtual_patch(raw)
    local p=(raw or ''):match('^[^?]*') or ''
    for i=1,3 do
        local d=ngx.unescape_uri(p)
        if d==p then break end
        p=d
    end
    p=p:lower():gsub('\\','/')

    local blocked={
        ['/vendor/phpunit/phpunit/src/util/php/eval-stdin.php']=true,
        ['/wp-config.php']=true,
        ['/.git/config']=true,
        ['/actuator/env']=true,
        ['/actuator/heapdump']=true
    }
    return blocked[p]==true
end

local function clamp_interval(value)
    local num = tonumber(value) or 120
    if num < 30 then num = 30 end
    if num > 3600 then num = 3600 end
    return num
end

local function get_discord_config(settings)
    local notifications = settings and settings.notifications or {}
    local webhook = (notifications.discord_webhook or ""):gsub("^%s+", ""):gsub("%s+$", "")
    if webhook == "" then
        webhook = env("WAF_DISCORD_WEBHOOK", "")
    end
    if webhook == "" then return nil end
    local interval = notifications.discord_interval or env("WAF_DISCORD_INTERVAL", "")
    return webhook, clamp_interval(interval)
end
local function send_discord_async(settings, domain, reason, ip, uri, ua)
    local webhook, interval = get_discord_config(settings)
    if not webhook then return end
    local key = "discord:" .. domain
    if not cache:add(key, ngx.time(), interval) then return end

    local reason_label = ({
        xss = "XSS detected",
        sqli = "SQL injection detected",
        cookie_poison = "Cookie poisoning",
        bot_filter = "Bad user-agent",
        l7_ddos = "Layer 7 rate limit",
        rate_limit = "Rate limit",
        js_challenge = "JS challenge"
    })[reason] or reason

    local payload = {
        content = string.format(
            "Zonely WAF blocked a request.\nDomain: %s\nReason: %s\nIP: %s\nPath: %s",
            domain or "-", reason_label or "-", ip or "-", uri or "-"
        )
    }

    ngx.timer.at(0, function(premature)
        if premature then return end
        local httpc = http.new()
        httpc:set_timeout(2000)
        httpc:request_uri(webhook, {
            method = "POST",
            body = cjson.encode(payload),
            headers = { ["Content-Type"] = "application/json" }
        })
        httpc:set_keepalive()
    end)
end
local function get_settings(host)
    local key = "settings:" .. host
    local cached = cache:get(key)
    if cached then
        local decoded = cjson.decode(cached)
        if decoded then return decoded end
    end

    local httpc = http.new()
    httpc:set_timeout(500)
    local api = env("WAF_API_BASE", "http://127.0.0.1:8080")
    local res = httpc:request_uri(api .. "/domains/" .. ngx.escape_uri(host) .. "/settings", {
        method = "GET",
        headers = { ["X-Waf-Token"] = env("WAF_API_TOKEN", "") }
    })
    if not res or res.status ~= 200 then return nil end
    local payload = cjson.decode(res.body or "")
    local settings = payload and payload.settings or nil
    if settings then
        local ttl = tonumber(env("WAF_CACHE_TTL", "5")) or 5
        cache:set(key, cjson.encode(settings), ttl)
    end
    return settings
end

-- Public pages linked from the storefront for merchant review.
local public_review_paths = {
    ["/"] = true,
    ["/tr"] = true,
    ["/tr/commerce"] = true,
    ["/tr/about"] = true,
    ["/tr/contact-us"] = true,
    ["/tr/privacy-policy"] = true,
    ["/tr/terms-of-service"] = true,
    ["/en"] = true,
    ["/en/commerce"] = true,
    ["/en/about"] = true,
    ["/en/contact-us"] = true,
    ["/en/privacy-policy"] = true,
    ["/en/terms-of-service"] = true,
}

local function is_bad_ua(ua)
    ua = (ua or ""):lower()
    local bad = { "curl", "wget", "python", "scrapy", "httpclient", "go%-http%-client", "libwww", "nikto" }
    for _, pat in ipairs(bad) do
        if ua:find(pat) then return true end
    end
    return false
end
local function is_trusted_bot(ua)
    ua = (ua or ""):lower()
    local ok = {
        -- Search engines
        "googlebot",
        "googleother",
        "google-inspectiontool",
        "google-cloudvertexbot",
        "bingbot",
        "slurp",
        "duckduckbot",
        "baiduspider",
        "yandexbot",
        "sogou",
        "exabot",
        "applebot",

        -- Social / preview
        "facebot",
        "facebookexternalhit",
        "twitterbot",
        "t.co",
        "linkedinbot",
        "discordbot",
        "discord",
        "slackbot",
        "telegrambot",
        "whatsapp",
        "redditbot",

        -- SEO
        "semrushbot",
        "ahrefsbot",
        "ccbot",

        -- OpenAI / ChatGPT
        "oai-searchbot",
        "chatgpt-user",
        "gptbot",

        -- ZONELY_V27_MANUAL_BOTS
        -- Search / Ads
        "adsbot-google", "storebot-google",
        "bingpreview", "petalbot",
        "qwantify", "mojeekbot",

        -- Social / Link Previews
        "pinterestbot", "embedly",
        "skypeuripreview", "viberbot",
        "linebot",

        -- AI Search
        "claudebot", "claude-searchbot",
        "claude-user", "perplexitybot",
        "perplexity-user", "youbot"
    }

    for _, pat in ipairs(ok) do
        if ua:find(pat, 1, true) then
            return true
        end
    end

    return false
end
local function get_inspect_payload(max_len)
      local content_length = tonumber(ngx.var.http_content_length or "0") or 0

    -- Defer large POST bodies to the application (XenForo).
    if content_length > 5000 then
        return ""
    end
    local parts = {}
    local args = ngx.var.args or ""
    if args ~= "" then table.insert(parts, args) end

    local method = ngx.req.get_method()
    if method == "POST" or method == "PUT" or method == "PATCH" then
        local ctype = ngx.var.http_content_type or ""
        local len = tonumber(ngx.var.http_content_length or "") or 0
        if len > 0 and len <= max_len and not ctype:find("multipart/form-data", 1, true) then
            ngx.req.read_body()
            local body = ngx.req.get_body_data() or ""
            if body ~= "" then table.insert(parts, body) end
        end
    end

    local merged = table.concat(parts, "&")
    if #merged > max_len then merged = merged:sub(1, max_len) end
    return merged
end

local function has_xss(payload)
    if not payload or payload == "" then return false end
    local v = payload:lower()
    local patterns = {
        "<script", "javascript:", "vbscript:",
        "onerror%s*=", "onload%s*=", "onmouseover%s*=",
        "document%.cookie", "document%.location", "window%.location",
        "<iframe", "<svg", "<img", "<meta", "<body", "<html"
    }
    for _, pat in ipairs(patterns) do
        if v:find(pat) then return true end
    end
    return false
end
local function has_sqli(payload)
    if not payload or payload == "" then return false end
    local v = payload:lower()
    local patterns = {
        "union%s+select",
        "select%s+.+%s+from",
        "insert%s+into",
        "update%s+.+%s+set",
        "delete%s+from",
        "drop%s+table",
        "sleep%s*%(",
        "benchmark%s*%(",
        "or%s+1%s*=%s*1",
        "and%s+1%s*=%s*1",
        "'%s*or%s*'1'%s*=%s*'1",
        "\"%s*or%s*\"1\"%s*=%s*\"1",
        "information_schema",
        "load_file%s*%(",
        "into%s+outfile",
        "xp_cmdshell"
    }
    for _, pat in ipairs(patterns) do
        if v:find(pat) then return true end
    end
    return false
end

local function is_cookie_poisoned(cookie)
    if not cookie or cookie == "" then return false end
    if cookie:find("[\r\n]") then return true end
    local v = cookie:lower()
    if v:find("set%-cookie") then return true end
    return false
end
local function pass_limit(zone, rate, key, burst)
    local lim = limit_req.new(zone, rate, burst or rate * 2)
    if not lim then return false end
    local delay = lim:incoming(key, true)
    if not delay then return false end
    return true
end

local function send_event_async(domain, action, reason)
    local sample = tonumber(env("WAF_INGEST_SAMPLE", "1")) or 1
    if action == "allowed" and math.random() > sample then return end
    local token = env("WAF_INGEST_TOKEN", "")
    if token == "" then token = env("WAF_API_TOKEN", "") end
    if token == "" then return end
    local api = env("WAF_API_BASE", "http://127.0.0.1:8080")
    local payload = {
        domain = domain,
        action = action,
        reason = reason or "",
        country = ngx.var.http_cf_ipcountry or "",
        ts = ngx.time()
    }
    local body = cjson.encode(payload)
    ngx.timer.at(0, function(premature)
        if premature then return end
        local httpc = http.new()
        httpc:set_timeout(200)
        httpc:request_uri(api .. "/events", {
            method = "POST",
            body = body,
            headers = {
                ["Content-Type"] = "application/json",
                ["X-Ingest-Token"] = token
            }
        })
        httpc:set_keepalive()
    end)
end

-- ZONELY_V271_API_GUARD
-- Bounded RAM counters; no additional analytics.
local function v271_guard(uri,args,host)
    local headers,err=ngx.req.get_headers(128,true)

    if err=='truncated' then return 431 end

    local cl=headers['content-length']
    local te=headers['transfer-encoding']

    if type(cl)=='table' or type(te)=='table' then
        return 400
    end

    if cl and te then return 400 end

    local raw_host=ngx.var.http_host or ''

    if #raw_host>253 or raw_host:find('[%c%s/@]') then
        return 400
    end

    local method=ngx.req.get_method()

    -- Limit excessive image ranges, not launcher downloads.
    if (method=='GET' or method=='HEAD')
       and public_static(uri) then

        local ext=(uri or ''):lower():match('%.([a-z0-9]+)$')

        local images={
            png=true,jpg=true,jpeg=true,gif=true,
            webp=true,avif=true,svg=true,ico=true
        }

        if images[ext] then
            local range=ngx.var.http_range or ''

            if #range>220 then return 416 end

            local n=0
            for _ in range:gmatch(',') do
                n=n+1
            end

            if n>7 then return 416 end
        end
    end

    local target=uri=='/Files/Controllers/ControllersAll.php'

    if not target
       and uri~='/login'
       and uri~='/register' then
        return nil
    end

    if method~='POST'
       and (not target or method~='GET') then
        return nil
    end

    local main=target and args and args.main or nil

    if type(main)=='table' then
        main=main[1]
    end

    main=type(main)=='string' and main:lower() or ''

    if #main>64 then main='other' end
    if not target then main=uri:sub(2) end

    local allowed=600

    if method=='GET' then
        allowed=3600
    end

    if method=='POST' and main=='login' then
        allowed=60
    elseif method=='POST' and main=='register' then
        allowed=45
    elseif method=='POST' and main=='supports' then
        allowed=180
    elseif method=='POST'
       and (main=='products' or main=='servers') then
        allowed=360
    elseif method=='POST'
       and (main=='credits' or main=='buys'
            or main=='licenses') then
        allowed=300
    end

    local ip=client_ip()
    local ua=(ngx.var.http_user_agent or ''):sub(1,160)

    local key='v271:api:'..ngx.md5(
        host..'|'..ip..'|'..ua..'|'..main
    )

    if not cache:get(key) then
        local unique=cache:incr(
            'v271:api:keys',1,0,60
        )

        -- Bounded short-lived state; fail open on pressure.
        if not unique or unique>2400 then
            return nil
        end
    end

    local count=cache:incr(key,1,0,60)

    if count and count>allowed then
        ngx.header['Retry-After']='60'
        return 429
    end

    return nil
end

-- ZONELY_V28_AUDITED: only directly verifiable peers get new strict quotas.
-- Direct CF peers are verified; internal proxy headers still require an audit.
local function v28_verified_ip()
    local peer=client_ip()
    local cf=(ngx.var.zonely_cf_edge=='1')
    if cf then
        local ip=ngx.var.http_cf_connecting_ip
        if type(ip)~='string' or #ip<3 or #ip>45 or
           ip:find('[^%x%.:]') then return nil end
        return ip
    end
    -- Never treat private/loopback Docker or Plesk peers as visitors.
    if peer=='' or peer:find('^127%.') or peer=='::1'
       or peer:find('^10%.') or peer:find('^192%.168%.')
       or peer:find('^169%.254%.') or peer:find('^172%.')
       or peer:find('^100%.')
       or peer:find('^fc') or peer:find('^fd')
       or peer:find('^fe80:') then return nil end
    return peer
end

local function v28_key(kind,host,ip)
    return 'v28:'..kind..':'..ngx.md5(host..'|'..ip)
end
local function v28_count(key, unique, max_unique, seconds)
    if not cache:get(key) then
        local n=cache:incr(unique,1,0,60)
        if not n or n>max_unique then return nil end
    end
    return cache:incr(key,1,0,seconds)
end
local function v28_early_guard(host,uri)
    local method=ngx.req.get_method()
    local headers,err=ngx.req.get_headers(128,true)
    if err=='truncated' then return 431 end
    if type(headers.host)=='table' then return 400 end
    local cl=headers['content-length']
    local te=headers['transfer-encoding']
    if type(cl)=='table' or type(te)=='table' or (cl and te) then
        return 400
    end
    if cl and (type(cl)~='string' or #cl>18 or
               not cl:match('^%d+$')) then return 400 end

    local ip=v28_verified_ip()
    if not ip then return nil end
    local path=(uri or ''):lower()
    local admin=(path:match('/admin%.php$')~=nil)
    if admin and method=='POST' then
        local count=v28_count(v28_key('adm',host,ip),
            'v28:adm_unique',1024,60)
        if count and count>90 then
            ngx.header['Retry-After']='60'; return 429
        end
    end
    if method~='GET' and method~='HEAD' then return nil end

    -- Mark only actual blocked probes; the original 403 still decides.
    local raw=ngx.var.request_uri or uri
    local lower=raw:lower()
    local probe=lower:find('%.env') or lower:find('/%.git')
       or lower:find('phpunit',1,true)
       or lower:find('actuator',1,true)
       or lower:find('wp%-config') or lower:find('/%.ssh')
       or lower:find('%.%./')
    if probe and (critical_path(raw) or virtual_patch(raw)) then
        local count=v28_count(v28_key('scan',host,ip),
            'v28:scan_unique',2048,60)
        if count and count>=8 then
            cache:set(v28_key('cool',host,ip),1,90)
        end
        return nil -- Existing critical-path check sends 403.
    end

    -- SEO, API, assets, downloads and payment paths never receive a scanner cooldown.
    if path=='/robots.txt' or path:find('sitemap',1,true)
       or path:find('^/files/api/') or path:find('^/files/controllers/')
       or path:find('^/files/src/mvc/http/endpoints/')
       or path:find('^/api/') or path:find('^/files/launcher/')
       or path:find('^/process') or public_static(uri) then return nil end

    if cache:get(v28_key('cool',host,ip)) then
        ngx.header['Retry-After']='90'; return 429
    end
end

-- Preserve a small, time-limited last-good copy of valid settings.
local v28_original_get_settings=get_settings
get_settings=function(host)
    local settings=v28_original_get_settings(host)
    local k='v28:settings:'..ngx.md5(host)
    if type(settings)=='table' then
        local encoded=cjson.encode(settings)
        if encoded and #encoded<=4096 then
            if cache:get(k) or
               ((cache:incr('v28:settings_unique',1,0,60) or 100000)<=128) then
                cache:set(k,encoded,90)
            end
        end
        return settings
    end
    local old=cache:get(k)
    if old then return cjson.decode(old) end
    return nil
end

-- Manual bot list helps previews, but POST never gets crawler privilege.
local v28_original_trusted_bot=is_trusted_bot
is_trusted_bot=function(ua)
    local m=ngx.req.get_method()
    return (m=='GET' or m=='HEAD') and v28_original_trusted_bot(ua)
end

function _M.ready()
    local host=env("SITE_DOMAIN","")
    local s=host~="" and get_settings(host)
    return s and s.edge and s.edge.layer7 and limit_req.new("waf_l7",s.edge.layer7.rate,s.edge.layer7.burst)~=nil
end

function _M.check()
    local uri = ngx.var.uri or ""
    local args = nil
    if uri == "/Files/Controllers/ControllersAll.php" then
        args = ngx.req.get_uri_args()
    end

    local host = normalize_domain(ngx.var.host or "")
    if host=='' or host~=env("SITE_DOMAIN","") then return ngx.exit(421) end
    local v28_status=v28_early_guard(host,uri)
    if v28_status then return ngx.exit(v28_status) end

    if critical_path(ngx.var.request_uri or uri)
       or virtual_patch(ngx.var.request_uri or uri) then
        return ngx.exit(403)
    end

    local method=ngx.req.get_method()

    if method=='TRACE'
       or method=='TRACK'
       or method=='CONNECT' then
        return ngx.exit(405)
    end

    local v271_status=v271_guard(uri,args,host)
    if v271_status then return ngx.exit(v271_status) end
    local settings = get_settings(host) or default_settings()
    local protections = settings.protections or {}
    local ip = client_ip()
    local ua = ngx.var.http_user_agent or ""
    if protections.l7_ddos then
        local rules = (settings.edge or {}).layer7 or {}
        local rate = tonumber(rules.rate) or tonumber(env("WAF_L7_LIMIT","20")) or 20
        if not pass_limit("waf_l7",rate,host..'|'..ip,tonumber(rules.burst)) then
            mark_strike(host,ip)
            send_event_async(host,"blocked","l7_ddos")
            send_discord_async(settings,host,"l7_ddos",ip,ngx.var.request_uri or uri,ua)
            ngx.header["Retry-After"]="1"
            return ngx.exit(429)
        end
    end
    if (method=='GET' or method=='HEAD')
       and public_static(uri) then
        return
    end

    local bypass = bypass_reason(uri, args)
    if bypass then
        if bypass ~= "assets" and bypass ~= "internal" then
            send_event_async(host, "allowed", "bypass:" .. bypass)
        end
        return
    end

    local trusted_bot = is_trusted_bot(ua)
    local bot_score,attack_score=risk_scores(host,ip,ua)

    local unhealthy=tonumber(
        cache:get('v26:origin:'..ngx.md5(host))
    ) or 0

    if unhealthy>=25
       and bot_score<=45
       and attack_score<=60
       and (method=='GET' or method=='HEAD')
       and not trusted_bot then
        send_event_async(host,'blocked','origin_shield')
        return ngx.exit(429)
    end

    do
local max_len = tonumber(env("WAF_INSPECT_MAX", "15000")) or 15000
        local sample = get_inspect_payload(max_len)
        if sample ~= "" then
            local decoded = ngx.unescape_uri(sample)
            if has_xss(decoded) or has_xss(sample) then
                send_event_async(host, "blocked", "xss")

    send_discord_async(settings, host, "xss", ip, ngx.var.request_uri or uri, ua)
                return ngx.exit(403)
            end
            if has_sqli(decoded) or has_sqli(sample) then
                send_event_async(host, "blocked", "sqli")

    send_discord_async(settings, host, "sqli", ip, ngx.var.request_uri or uri, ua)
                return ngx.exit(403)
            end
        end

        if is_cookie_poisoned(ngx.var.http_cookie or "") then
            send_event_async(host, "blocked", "cookie_poison")

    send_discord_async(settings, host, "cookie_poison", ip, ngx.var.request_uri or uri, ua)
return ngx.exit(403)
        end
    end



    local request_path = ngx.var.request_uri or ""
    local public_review_request = ngx.var.host == "zonely.gen.tr"
        and (method == "GET" or method == "HEAD")
        and not ngx.var.http_authorization
        and not ngx.var.http_cookie
        and (public_review_paths[request_path]
            or public_review_paths[(request_path:gsub("/$", ""))])

    if protections.bot_filter and not trusted_bot and is_bad_ua(ua)
       and not public_review_request then
        send_event_async(host, "blocked", "bot_filter")

    send_discord_async(settings, host, "bot_filter", ip, ngx.var.request_uri or uri, ua)
return ngx.exit(403)
    end
    if protections.rate_limit then
        local rate = tonumber(env("WAF_RATE_LIMIT", "60")) or 60
        if not pass_limit("waf_rate", rate, host..'|'..ip) then
            mark_strike(host,ip)
            send_event_async(host, "blocked", "rate_limit")

    send_discord_async(settings, host, "rate_limit", ip, ngx.var.request_uri or uri, ua)
            return ngx.exit(429)
        end
    end
local loading = settings.loading or {}

if protections.js_challenge
   and loading.enabled ~= false
   and not trusted_bot
   and method=='GET'
   and strike_count(host,ip)>=3
   and (ngx.var.http_accept or ''):find('text/html',1,true)
   and not has_valid_pass(ip,ua) then

    send_event_async(host, "blocked", "js_challenge")
    send_discord_async(
        settings,host,"js_challenge",ip,
        ngx.var.request_uri or uri,ua
    )

    return ngx.redirect(
        '/__waf_challenge?ref=' ..
        ngx.escape_uri(ngx.var.request_uri or '/'),
        302
    )
end


if trusted_bot then return end
send_event_async(host, "allowed", "allowed")

end

-- ZONELY_V26_RESPONSE
function _M.response_guard()
    local status=ngx.status
    if status==101 then return end

    local h=ngx.header
    local ct=tostring(h['Content-Type'] or ''):lower()
    local html=ct:find('^text/html')~=nil
    local image=ct:find('^image/')~=nil
    local css=ct:find('^text/css')~=nil
    local js=ct:find('javascript',1,true)~=nil

    if html or image or css or js then
        if not h['X-Content-Type-Options'] then
            h['X-Content-Type-Options']='nosniff'
        end
    end

    if html then
        if not h['Referrer-Policy'] then
            h['Referrer-Policy']='strict-origin-when-cross-origin'
        end
        if status==200
           and not h['Cache-Control']
           and (h['Set-Cookie']
                or ngx.var.http_authorization) then
            h['Cache-Control']='private, no-store'
        end
    end

    if status==502 or status==503 or status==504 then
        local host=normalize_domain(ngx.var.host or '')
        if host~='' then
            cache:incr(
                'v26:origin:'..ngx.md5(host),1,0,30
            )
        end
    end

    if status~=200 or not (image or css or js) then
        return
    end

    local uri=ngx.var.uri or ''
    if not public_static(uri) then return end

    if h['Cache-Control']
       or h['Set-Cookie']
       or h['Content-Disposition']
       or h['Content-Range']
       or h['Expires']
       or h['Pragma'] then
        return
    end

    if ngx.var.http_cookie
       or ngx.var.http_authorization
       or (ngx.var.args and ngx.var.args~='') then
        return
    end

    local vary=h['Vary']
    if type(vary)=='table' then return end
    vary=tostring(vary or ''):lower()
    if vary~='' and vary~='accept-encoding' then
        return
    end

    local hash=uri:lower():match(
        '%.([0-9a-f]+)%.[a-z0-9]+$'
    )

    if hash and #hash>=8 and #hash<=64 then
        h['Cache-Control']='public, max-age=86400'
    end
end

function _M.challenge()
    local host = normalize_domain(ngx.var.host or "")
    local settings = get_settings(host) or default_settings()
    local loading = settings.loading or {}

    local title = loading.title or "Security check in progress"
    local message = loading.message or "We are analyzing the traffic and you will be redirected shortly."
    local subtitle = loading.subtitle or "This should only take a moment."
    local logo = loading.logo_url or ""
    local bg = loading.bg_color or "#ffffff"
    local text = loading.text_color or "#0b1220"
    local accent = loading.accent_color or "#1b66ff"
    local show_spinner = (loading.show_spinner ~= false)
local ref = ngx.var.arg_ref
if not ref or ref == "" then ref = "/" end
ref = ngx.unescape_uri(ref)
if ref:sub(1,1) ~= "/" or ref:sub(1,2) == "//" then
  ref = "/"
end
local ref_js = cjson.encode(ref)

    local logo_html = ""
    if logo ~= "" then
        logo_html = '<img class="logo" src="' .. logo .. '" alt="logo" />'
    end

    local dots_html = ""
    if show_spinner then
        dots_html = [[
        <div class="dots" aria-hidden="true">
          <span class="dot"></span><span class="dot"></span><span class="dot"></span>
        </div>
        ]]
    end

    local html = string.format([[
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>%s</title>

  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Poppins:wght@300;400;500;600;700&display=swap" rel="stylesheet">

  <style>
    :root{--bg:%s;--ink:%s;--muted:rgba(11,18,32,.62);--blue:%s;}
    *{box-sizing:border-box}
    body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--ink);font-family:"Poppins",ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;}
    .center{width:min(820px,92vw);text-align:center;padding:24px 12px;}
    .logo{max-width:88px;max-height:88px;margin:0 auto 8px;display:block;}
    .dots{display:inline-flex;gap:10px;align-items:center;justify-content:center;margin-bottom:14px;}
    .dot{width:9px;height:9px;border-radius:50%%;background:var(--blue);opacity:.9;animation:b 1.05s infinite ease-in-out;}
    .dot:nth-child(2){animation-delay:.14s}.dot:nth-child(3){animation-delay:.28s}
    @keyframes b{0%%,80%%,100%%{transform:translateY(0);opacity:.55}40%%{transform:translateY(-9px);opacity:1}}
    .title{margin:0;font-weight:500;font-size:28px;letter-spacing:-.2px;line-height:1.2;}
    .sub{margin:10px 0 0;color:var(--muted);font-weight:400;font-size:14px;line-height:1.7;}
    .meta{margin-top:16px;display:flex;flex-direction:column;gap:6px;align-items:center;justify-content:center;color:rgba(11,18,32,.78);font-weight:500;font-size:13px;}
    .mono{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,"Liberation Mono","Courier New",monospace;font-weight:700;letter-spacing:.15px;color:rgba(11,18,32,.92);}
    .footer{position:fixed;left:0;right:0;bottom:18px;text-align:center;color:rgba(11,18,32,.60);font-weight:650;font-size:12px;padding:0 10px;}
  </style>
</head>
<body>
  <div class="center">
    %s
    %s
    <h1 class="title">%s</h1>
    <p class="sub">%s</p>
    <p class="sub">%s</p>
	
    <div class="meta">
      <div>Country: <span id="country" class="mono">loading</span></div>
      <div>Ray ID: <span id="ray" class="mono">loading</span></div>
    </div>
  </div>
  <div class="footer">Protected by Zonely WAF</div>
  <script>
    (function(){
      function safe(v){return (v && v!=="null" && v!=="undefined")?v:"";}
      function randHex(len){var s="";for(var i=0;i<len;i++){s+=Math.floor(Math.random()*16).toString(16);}return s;}
      function genRay(){
        try{
          if(window.crypto&&crypto.getRandomValues){
            var a=Array.from(crypto.getRandomValues(new Uint8Array(10))).map(function(b){return b.toString(16).padStart(2,"0");}).join("");
            var b=Array.from(crypto.getRandomValues(new Uint8Array(6))).map(function(b){return b.toString(16).padStart(2,"0");}).join("");
            return a+"-"+b;
          }
        }catch(e){}
        return randHex(20)+"-"+randHex(12);
      }
      document.getElementById("ray").textContent=genRay();
      fetch("/__zonely_meta",{cache:"no-store"})
        .then(function(r){return r.json();})
        .then(function(d){
          var country=safe(d.country)||"--";
          document.getElementById("country").textContent=country;
          var ray=safe(d.ray); if(ray) document.getElementById("ray").textContent=ray;
        })
        .catch(function(){document.getElementById("country").textContent="--";});
    })();
  </script>
<script>
  setTimeout(function(){
    var ref = %s;
    try { ref = decodeURIComponent(ref); } catch (e) { ref = "/"; }
    if (!ref.startsWith("/") || ref.startsWith("//")) ref = "/";
    window.location = ref;
  }, 1200);
</script>
</body>
</html>
]], title, bg, text, accent, logo_html, dots_html, title, message, subtitle, ref_js)

local ip = client_ip()
local ua = ngx.var.http_user_agent or ""
local token = make_pass_token(ip, ua)
store_pass_token(token, ip, ua)

ngx.header["Content-Type"] = "text/html; charset=utf-8"
local cookie = "waf_pass=" .. token .. "; Max-Age=" .. pass_ttl() .. "; Path=/; SameSite=Lax; HttpOnly"
if ngx.var.https == "on" then
  cookie = cookie .. "; Secure"
end

local suffix = ".zonely.gen.tr"
if host == "zonely.gen.tr" or host:sub(-#suffix) == suffix then
  cookie = cookie .. "; Domain=" .. suffix
end
ngx.header["Set-Cookie"] = cookie

ngx.header["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
ngx.header["Pragma"] = "no-cache"
ngx.header["Expires"] = "0"
ngx.header["Refresh"] = "1; url=" .. ref

ngx.say(html)

end

return _M
	
	
