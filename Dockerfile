#
# IceSpider Dockerfile - Enhanced SpiderFoot with Ollama AI Integration
#
# Based on SpiderFoot Full image with additional OSINT tools and AI capabilities
#
# Usage:
#   docker-compose up -d --build
#

FROM python:3.11-slim AS build

# Install build dependencies
RUN apt-get -y update && apt-get -y install --no-install-recommends \
    gcc g++ git curl wget \
    python3-dev libssl-dev libffi-dev \
    libxslt1-dev libxml2-dev libjpeg62-turbo-dev \
    zlib1g-dev libopenjp2-7-dev \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt /tmp/requirements.txt
RUN pip install -U pip && pip install -r /tmp/requirements.txt


FROM python:3.11-slim

# Install runtime dependencies and OSINT tools
RUN apt-get -y update && apt-get -y install --no-install-recommends \
    git curl wget unzip \
    nmap nbtscan onesixtyone \
    dnsutils bsdmainutils coreutils \
    tor torsocks \
    whois netcat-openbsd \
    libxslt1.1 libxml2 libjpeg62-turbo zlib1g libopenjp2-7 \
    && rm -rf /var/lib/apt/lists/*

# Create user
RUN groupadd spiderfoot \
    && useradd -m -g spiderfoot -d /home/spiderfoot -s /sbin/nologin \
    -c "SpiderFoot User" spiderfoot

# Install Go-based tools
RUN apt-get -y update && apt-get -y install --no-install-recommends golang && \
    rm -rf /var/lib/apt/lists/*
ENV GOPATH="/go"
ENV PATH="$GOPATH/bin:$PATH"
RUN mkdir -p "$GOPATH/src" "$GOPATH/bin"

# Install Nuclei (vulnerability scanner)
RUN mkdir -p /tools && cd /tools \
    && NUCLEI_VERSION=$(curl -s https://api.github.com/repos/projectdiscovery/nuclei/releases/latest | grep '"tag_name"' | head -1 | cut -d'"' -f4 | tr -d 'v') \
    && wget -q "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip" -O nuclei.zip 2>/dev/null \
    || wget -q "https://github.com/projectdiscovery/nuclei/releases/download/v2.9.15/nuclei_2.9.15_linux_amd64.zip" -O nuclei.zip \
    && unzip -q nuclei.zip -d /tools/ && rm nuclei.zip \
    && git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates.git /tools/nuclei-templates

# Install testssl.sh
RUN cd /tools && git clone --depth 1 https://github.com/drwetter/testssl.sh.git

# Install Python-based tools
COPY --from=build /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
RUN pip install --no-cache-dir dnstwist snallygaster trufflehog

# Install wafw00f
RUN cd /tools && git clone --depth 1 https://github.com/EnableSecurity/wafw00f \
    && cd wafw00f && python3 setup.py install

# Place database and logs outside installation directory
ENV SPIDERFOOT_DATA=/var/lib/spiderfoot
ENV SPIDERFOOT_LOGS=/var/lib/spiderfoot/log
ENV SPIDERFOOT_CACHE=/var/lib/spiderfoot/cache

RUN mkdir -p $SPIDERFOOT_DATA $SPIDERFOOT_LOGS $SPIDERFOOT_CACHE \
    && chown -R spiderfoot:spiderfoot $SPIDERFOOT_DATA

# Clone SpiderFoot source from GitHub
WORKDIR /home/spiderfoot
RUN git clone --depth 1 https://github.com/smicallef/spiderfoot.git /tmp/spiderfoot \
    && cp -a /tmp/spiderfoot/* /tmp/spiderfoot/.??* /home/spiderfoot/ 2>/dev/null; \
    rm -rf /tmp/spiderfoot

# Overlay IceSpider custom modules on top of SpiderFoot modules
COPY modules/ /home/spiderfoot/modules/

# Overlay IceSpider custom correlation rules
COPY correlations/ /home/spiderfoot/correlations/

# Copy orchestrator scripts
COPY scripts/ /home/spiderfoot/scripts/

# Set ownership
RUN chown -R spiderfoot:spiderfoot /home/spiderfoot \
    && chown -R spiderfoot:spiderfoot /tools

USER spiderfoot

EXPOSE 5001

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5001')" || exit 1

# Configure tool paths and start SpiderFoot
CMD python -c 'from spiderfoot import SpiderFootDb; \
db = SpiderFootDb({"__database": "/var/lib/spiderfoot/spiderfoot.db"}); \
db.configSet({ \
    "sfp_tool_dnstwist:dnstwistpath": "/opt/venv/bin/dnstwist", \
    "sfp_tool_wafw00f:wafw00f_path": "/opt/venv/bin/wafw00f", \
    "sfp_tool_onesixtyone:onesixtyone_path": "/usr/bin/onesixtyone", \
    "sfp_tool_testsslsh:testsslsh_path": "/tools/testssl.sh/testssl.sh", \
    "sfp_tool_snallygaster:snallygaster_path": "/opt/venv/bin/snallygaster", \
    "sfp_tool_trufflehog:trufflehog_path": "/opt/venv/bin/trufflehog", \
    "sfp_tool_nuclei:nuclei_path": "/tools/nuclei", \
    "sfp_tool_nuclei:template_path": "/tools/nuclei-templates", \
    "sfp_tool_nbtscan:nbtscan_path": "/usr/bin/nbtscan", \
    "sfp_tool_nmap:nmappath": "/usr/bin/nmap" \
})' 2>/dev/null; exec python sf.py -l 0.0.0.0:5001
