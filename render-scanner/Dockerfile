FROM mcr.microsoft.com/playwright:v1.56.1-noble

ENV NODE_ENV=production \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    PORT=10000

WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY server.js ./
COPY security.js ./

# Tarayıcı işlemini root olmayan pwuser ile çalıştır.
USER pwuser
EXPOSE 10000
CMD ["npm", "start"]
