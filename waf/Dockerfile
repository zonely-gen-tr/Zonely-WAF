FROM openresty/openresty:alpine-fat
RUN apk add --no-cache perl curl ca-certificates
RUN /usr/local/openresty/bin/opm get ledgetech/lua-resty-http

COPY nginx.conf waf.lua /usr/local/openresty/nginx/conf/
