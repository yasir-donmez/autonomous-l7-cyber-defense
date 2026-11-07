FROM nginx:1.25-alpine

COPY nginx.conf /etc/nginx/nginx.conf
COPY conf.d/blocklist.conf /etc/nginx/conf.d/blocklist.conf

# Ensure directory for log exists
RUN mkdir -p /var/log/nginx && touch /var/log/nginx/access.json.log

EXPOSE 80

CMD ["nginx", "-g", "daemon off;"]
