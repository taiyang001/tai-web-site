FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm install --omit=dev --silent
COPY server.js ./
EXPOSE 8080
CMD ["node", "server.js"]
