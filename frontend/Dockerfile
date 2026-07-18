FROM node:20-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci
COPY . .
ARG VITE_API_URL=""
ENV VITE_API_URL=$VITE_API_URL
RUN npm run build

FROM nginx:alpine
RUN rm /etc/nginx/conf.d/default.conf
COPY nginx.conf /etc/nginx/conf.d/app.conf
COPY --from=builder /app/dist /usr/share/nginx/html
# Stub env-config.js so the page still loads when no entrypoint runs
# (e.g. helm chart with custom command). The real one is regenerated
# from env at container start by 40-wolfee-config.sh below.
RUN echo 'window.WOLFEE_CONFIG = {};' > /usr/share/nginx/html/env-config.js
# nginx:alpine runs every executable in /docker-entrypoint.d/ before
# starting nginx — naming our script `40-...` puts it after the upstream
# 30-tune-worker-processes step.
COPY docker-entrypoint.sh /docker-entrypoint.d/40-wolfee-config.sh
RUN chmod +x /docker-entrypoint.d/40-wolfee-config.sh
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
