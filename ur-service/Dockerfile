FROM node:22-alpine

RUN apk add --no-cache curl ca-certificates

WORKDIR /app
COPY package.json ./
COPY server.js ./

ENV PORT=7860
EXPOSE 7860

CMD ["node", "server.js"]
