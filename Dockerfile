FROM node:20-slim

RUN apt-get update && apt-get install -y \
    nmap hydra ffuf sqlmap proxychains4 \
    python3-pip python3-venv git curl wget golang jq default-jre \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY package*.json ./
RUN npm install

COPY . .
RUN chmod +x scripts/install-deps.sh

ENTRYPOINT ["node", "src/index.js"]
