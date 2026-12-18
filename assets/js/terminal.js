// Terminal Emulator Logic
document.addEventListener('DOMContentLoaded', function() {
  const terminalInput = document.getElementById('terminal-input');
  const terminalOutput = document.getElementById('terminal-output');
  const terminalWindow = document.getElementById('terminal-window');

  let commandHistory = [];
  let historyIndex = -1;

  // Focus input when clicking terminal, unless selecting text
  terminalWindow.addEventListener('click', function(e) {
    const selection = window.getSelection();
    if (selection.toString().length === 0) {
      terminalInput.focus();
    }
  });

  // Copy Terminal Button Logic
  const copyBtn = document.getElementById('copy-terminal-btn');
  if (copyBtn) {
    copyBtn.addEventListener('click', function() {
      const textToCopy = terminalOutput.innerText;
      if (window.copyToClipboard) {
        window.copyToClipboard(textToCopy, copyBtn);
      } else {
        console.error('copyToClipboard function not found');
      }
    });
  }

  // Terminal Window Controls
  const btnYellow = document.getElementById('terminal-btn-yellow');
  const btnGreen = document.getElementById('terminal-btn-green');
  const btnRed = document.getElementById('terminal-btn-red');
  const terminalSection = terminalWindow ? terminalWindow.closest('.terminal-section') : null;
  const terminalHeader = terminalSection
    ? terminalSection.querySelector('.terminal-header')
    : document.querySelector('.terminal-section .terminal-header');

  function isTerminalMinimized() {
    return terminalWindow && terminalWindow.style.display === 'none';
  }

  function restoreTerminalWindow() {
    if (!terminalWindow) return;
    terminalWindow.style.display = '';
    if (terminalHeader) {
      terminalHeader.style.borderBottomLeftRadius = '0';
      terminalHeader.style.borderBottomRightRadius = '0';
      terminalHeader.style.borderBottom = 'none';
    }
  }

  function setTerminalMaximized(on) {
    if (!terminalSection) return;
    terminalSection.classList.toggle('is-maximized', !!on);
    if (btnGreen) btnGreen.title = on ? 'Restore size' : 'Maximize';
  }

  function resetTerminalChrome() {
    setTerminalMaximized(false);
    restoreTerminalWindow();
  }

  if (btnYellow && terminalWindow) {
    btnYellow.addEventListener('click', function() {
      setTerminalMaximized(false);
      terminalWindow.style.display = 'none';
      // Remove bottom border radius from header when minimized
      if (terminalHeader) {
        terminalHeader.style.borderBottomLeftRadius = '0';
        terminalHeader.style.borderBottomRightRadius = '0';
        terminalHeader.style.borderBottom = '1px solid var(--color-primary)';
      }
    });
  }

  if (btnGreen && terminalWindow) {
    btnGreen.addEventListener('click', function() {
      const wasMinimized = isTerminalMinimized();
      if (wasMinimized) {
        restoreTerminalWindow();
        // Coming back from minimize: expand if not already maximized
        if (terminalSection && !terminalSection.classList.contains('is-maximized')) {
          setTerminalMaximized(true);
        }
      } else {
        setTerminalMaximized(!(terminalSection && terminalSection.classList.contains('is-maximized')));
      }
      terminalInput.focus();
    });
  }

  if (btnRed && terminalOutput) {
    btnRed.addEventListener('click', function() {
      resetTerminalChrome();
      terminalOutput.innerHTML = '';
      terminalInput.focus();
    });
  }

  terminalInput.addEventListener('keydown', function(e) {
    if (e.key === 'Enter') {
      const input = terminalInput.value;
      
      if (input.trim() !== '') {
        commandHistory.push(input);
        historyIndex = commandHistory.length;
      }
      
      processCommand(input);
      terminalInput.value = '';
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (historyIndex > 0) {
        historyIndex--;
        terminalInput.value = commandHistory[historyIndex];
      }
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (historyIndex < commandHistory.length - 1) {
        historyIndex++;
        terminalInput.value = commandHistory[historyIndex];
      } else {
        historyIndex = commandHistory.length;
        terminalInput.value = '';
      }
    }
  });

  function processCommand(input) {
    const parts = input.trim().split(/\s+/);
    const command = parts[0].toLowerCase();
    const args = parts.slice(1);

    // Add command to output
    addToOutput(`guest@timsonner.com:~$ ${input}`);

    if (input.trim() === '') return;

    switch(command) {
      case 'help':
        addToOutput('Available commands: help, clear, date, whois, dns, osint, ports, asn, reverseip, certs, subdomains, headers, mac, cve, news, subnet');
        break;
      case 'news':
        handleNews(args);
        break;
      case 'subnet':
        handleSubnet(args);
        break;
      case 'date':
        addToOutput(new Date().toString());
        break;
      case 'clear':
        terminalOutput.innerHTML = '';
        break;
      case 'whois':
        handleWhois(args);
        break;
      case 'dns':
        handleDns(args);
        break;
      case 'osint':
        handleOsint(args);
        break;
      case 'ports':
        handlePorts(args);
        break;
      case 'asn':
        handleAsn(args);
        break;
      case 'reverseip':
        handleReverseIp(args);
        break;
      case 'certs':
        handleCerts(args);
        break;
      case 'subdomains':
        handleSubdomains(args);
        break;
      case 'headers':
        handleHeaders(args);
        break;
      case 'cve':
        handleCVE(args);
        break;
      case 'mac':
        handleMac(args);
        break;
      default:
        addToOutput(`Command not found: ${command}`, 'command-error');
    }
    
    // Scroll to bottom
    terminalWindow.scrollTop = terminalWindow.scrollHeight;
  }

  function addToOutput(text, className = '', isHtml = false) {
    const div = document.createElement('div');
    div.className = `terminal-line ${className}`;
    if (isHtml) {
      div.innerHTML = text;
    } else {
      div.textContent = text;
    }
    terminalOutput.appendChild(div);
  }

  function isEditableFocusTarget(el) {
    if (!el || !el.tagName) return false;
    const tag = el.tagName.toUpperCase();
    if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true;
    return !!el.isContentEditable;
  }

  function scrollToTerminalAndFocus() {
    const terminalEl = document.getElementById('terminal');
    if (terminalEl) {
      terminalEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
    if (terminalInput) {
      terminalInput.focus({ preventScroll: true });
    }
  }

  async function resolveTargetToIp(target, logResolution) {
    const isIpv4 = /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(target);
    const isIpv6 = target.includes(':');
    if (isIpv4 || isIpv6) {
      return target;
    }
    if (logResolution) {
      addToOutput(`Resolving domain ${target}...`);
    }
    let dnsResp = await fetch(`https://dns.google/resolve?name=${target}&type=A`);
    let dnsData = await dnsResp.json();
    if (dnsData.Answer) {
      const aRecord = dnsData.Answer.find(r => r.type === 1);
      if (aRecord) {
        if (logResolution) addToOutput(`Resolved to IPv4: ${aRecord.data}`);
        return aRecord.data;
      }
    }
    dnsResp = await fetch(`https://dns.google/resolve?name=${target}&type=AAAA`);
    dnsData = await dnsResp.json();
    if (dnsData.Answer) {
      const aaaaRecord = dnsData.Answer.find(r => r.type === 28);
      if (aaaaRecord) {
        if (logResolution) addToOutput(`Resolved to IPv6: ${aaaaRecord.data}`);
        return aaaaRecord.data;
      }
    }
    throw new Error('Could not resolve domain (No A or AAAA records found)');
  }

  function subdomainsFromCrtEntries(data) {
    const subdomains = new Set();
    data.forEach(entry => {
      const nameValue = entry.name_value;
      const names = nameValue.split('\n');
      names.forEach(name => {
        if (!name.includes('*')) {
          subdomains.add(name.toLowerCase());
        }
      });
    });
    return Array.from(subdomains).sort();
  }

  function subdomainsFromCertSpotterIssuances(issuances) {
    const names = new Set();
    issuances.forEach(item => {
      (item.dns_names || []).forEach(n => {
        if (n && !n.includes('*')) {
          names.add(n.toLowerCase());
        }
      });
    });
    return Array.from(names).sort();
  }

  async function fetchInternetDb(ip) {
    const response = await fetch(`https://internetdb.shodan.io/${ip}`);
    if (response.status === 404) {
      return null;
    }
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    return response.json();
  }

  function printInternetDb(data, sectionLabel) {
    addToOutput(sectionLabel);
    if (!data) {
      addToOutput('  No information available.');
      return;
    }
    if (data.ports && data.ports.length) {
      addToOutput(`  Open Ports: ${data.ports.slice().sort((a, b) => a - b).join(', ')}`);
    } else {
      addToOutput('  Open Ports: none listed');
    }
    if (data.hostnames && data.hostnames.length) {
      addToOutput(`  Hostnames: ${data.hostnames.join(', ')}`);
    }
    if (data.tags && data.tags.length) {
      addToOutput(`  Tags: ${data.tags.join(', ')}`);
    }
    if (data.vulns && data.vulns.length) {
      addToOutput(`  CVEs: ${data.vulns.join(', ')}`);
    }
    if (data.cpes && data.cpes.length) {
      const shown = data.cpes.slice(0, 15);
      const suffix = data.cpes.length > 15 ? ` (+${data.cpes.length - 15} more)` : '';
      addToOutput(`  CPEs: ${shown.join(', ')}${suffix}`);
    }
  }

  async function printGeoNetworkInfo(ip) {
    const continentNames = { AF: 'Africa', AN: 'Antarctica', AS: 'Asia', EU: 'Europe', NA: 'North America', OC: 'Oceania', SA: 'South America' };
    let printed = false;

    try {
      const geoResponse = await fetch(`https://ipapi.co/${ip}/json/`);
      const geoData = await geoResponse.json();
      if (geoResponse.ok && !geoData.error) {
        const flag = geoData.country
          ? geoData.country.toUpperCase().split('').map(c => String.fromCodePoint(0x1F1E6 - 65 + c.charCodeAt(0))).join('')
          : '';
        const continent = continentNames[geoData.continent_code] || geoData.continent_code || 'N/A';
        addToOutput('[Network Info]');
        addToOutput(`  IP Type: ${ip.includes(':') ? 'IPv6' : 'IPv4'}`);
        addToOutput(`  Location: ${geoData.city || 'N/A'}, ${geoData.region || 'N/A'}, ${geoData.country_name || 'N/A'} ${flag}`);
        addToOutput(`  Continent: ${continent} (${geoData.continent_code || 'N/A'})`);
        addToOutput(`  Coordinates: ${geoData.latitude}, ${geoData.longitude}`);
        if (geoData.postal) addToOutput(`  Postal Code: ${geoData.postal}`);
        if (geoData.country_calling_code) addToOutput(`  Calling Code: ${geoData.country_calling_code}`);
        if (geoData.asn) addToOutput(`  ASN: ${geoData.asn}`);
        if (geoData.org) addToOutput(`  Org: ${geoData.org}`);
        if (geoData.timezone) addToOutput(`  Timezone: ${geoData.timezone} (UTC${geoData.utc_offset || ''})`);
        printed = true;
      }
    } catch (e) {
      // try fallback
    }

    if (!printed) {
      try {
        const resp = await fetch(`https://ipwho.is/${ip}`);
        const data = await resp.json();
        if (resp.ok && data.success !== false) {
          const flag = data.country_code
            ? data.country_code.toUpperCase().split('').map(c => String.fromCodePoint(0x1F1E6 - 65 + c.charCodeAt(0))).join('')
            : '';
          addToOutput('[Network Info]');
          addToOutput(`  IP Type: ${ip.includes(':') ? 'IPv6' : 'IPv4'}`);
          addToOutput(`  Location: ${data.city || 'N/A'}, ${data.region || 'N/A'}, ${data.country || 'N/A'} ${flag}`);
          if (data.latitude != null) addToOutput(`  Coordinates: ${data.latitude}, ${data.longitude}`);
          if (data.asn) addToOutput(`  ASN: AS${data.asn}`);
          if (data.org || data.isp) addToOutput(`  Org: ${data.org || data.isp}`);
          if (data.timezone && data.timezone.id) addToOutput(`  Timezone: ${data.timezone.id}`);
          printed = true;
        } else {
          addToOutput(`[Network Info] Failed: ${data.message || 'Unknown error'}`, 'command-error');
        }
      } catch (e) {
        addToOutput(`[Network Info] Error: ${e.message}`, 'command-error');
      }
    }
  }

  async function handleWhois(args) {
    if (args.length === 0) {
      addToOutput('Usage: whois <domain>');
      return;
    }
    
    const domain = args[0];
    addToOutput(`Querying RDAP for ${domain}...`);
    
    try {
      const response = await fetch(`https://rdap.org/domain/${domain}`);
      
      if (!response.ok) {
        if (response.status === 404) {
          addToOutput(`Domain '${domain}' not found or TLD not supported.`, 'command-error');
        } else {
          addToOutput(`Error querying domain: ${response.status}`, 'command-error');
        }
        return;
      }
      
      const data = await response.json();
      
      // Format Output
      addToOutput('----------------------------------------');
      addToOutput(`Domain Name: ${data.ldhName || data.handle}`);
      if (data.handle) addToOutput(`Registry Domain ID: ${data.handle}`);
      
      if (data.status) {
        addToOutput(`Status: ${data.status.join(', ')}`);
      }
      
      if (data.secureDNS) {
         addToOutput(`DNSSEC: ${data.secureDNS.delegationSigned ? 'signedDelegation' : 'unsigned'}`);
      }
      
      if (data.events) {
        data.events.forEach(event => {
          let date = new Date(event.eventDate).toISOString().split('T')[0];
          addToOutput(`${event.eventAction}: ${date}`);
        });
      }
      
      if (data.nameservers) {
        const ns = data.nameservers.map(n => n.ldhName).join(', ');
        addToOutput(`Name Servers: ${ns}`);
      }
      
      // Process Entities (Registrar, Registrant, Admin, etc.)
      if (data.entities) {
        addToOutput(''); // Spacer
        processEntities(data.entities);
      }
      
      // Notices
      if (data.notices) {
        addToOutput('');
        data.notices.forEach(notice => {
           if (notice.title) addToOutput(`Notice: ${notice.title}`);
           if (notice.description) notice.description.forEach(d => addToOutput(`  ${d}`));
        });
      }
      
      addToOutput('----------------------------------------');
      addToOutput('Data provided by rdap.org');
      
    } catch (error) {
      addToOutput(`Network error: ${error.message}`, 'command-error');
    }
    
    // Scroll to bottom after async operation
    terminalWindow.scrollTop = terminalWindow.scrollHeight;
  }

  async function handleDns(args) {
    if (typeof DnsLookup === 'undefined') {
      addToOutput('DNS module failed to load.', 'command-error');
      return;
    }

    if (args.length === 0) {
      DnsLookup.usageLines().forEach((line) => addToOutput(line));
      return;
    }

    const target = args[0];
    const extra = args.slice(1);
    addToOutput(`Querying DNS for ${target}...`);

    try {
      const result = await DnsLookup.lookup(target, extra);
      result.lines.forEach((line) => addToOutput(line));
    } catch (error) {
      addToOutput(`DNS error: ${error.message}`, 'command-error');
    }

    terminalWindow.scrollTop = terminalWindow.scrollHeight;
  }

  async function handleOsint(args) {
    if (args.length === 0) {
      addToOutput('Usage: osint <ip_address|domain>');
      return;
    }

    const target = args[0];
    let ip;
    try {
      ip = await resolveTargetToIp(target, true);
    } catch (e) {
      addToOutput(`DNS Error: ${e.message}`, 'command-error');
      return;
    }

    addToOutput(`Gathering intelligence for ${ip}...`);
    addToOutput('----------------------------------------');

    await printGeoNetworkInfo(ip);

    try {
      const idb = await fetchInternetDb(ip);
      printInternetDb(idb, '[Shodan InternetDB]');
    } catch (e) {
      addToOutput(`[Shodan InternetDB] Error: ${e.message}`, 'command-error');
    }

    // 2. Tor Node Check (Onionoo)
    try {
        const torResponse = await fetch(`https://onionoo.torproject.org/details?search=${ip}`);
        const torData = await torResponse.json();
        
        if (torData.relays.length > 0 || torData.bridges.length > 0) {
            addToOutput(`[Tor Check]`);
            addToOutput(`  ⚠️  CONFIRMED TOR NODE`, 'command-error');
            if (torData.relays.length > 0) {
                const relay = torData.relays[0];
                addToOutput(`  Nickname: ${relay.nickname}`);
                addToOutput(`  Platform: ${relay.platform}`);
                addToOutput(`  Contact: ${relay.contact || 'None'}`);
            }
        }
    } catch (e) {
        // Silent fail for Tor check if network error, or log it
        // addToOutput(`[Tor Check] Error: ${e.message}`, 'command-error');
    }

    // 3. Reputation/Spam Check (StopForumSpam)
    try {
      const spamResponse = await fetch(`https://api.stopforumspam.org/api?ip=${ip}&json`);
      const spamData = await spamResponse.json();

      addToOutput(`[Reputation Check]`);
      if (spamData.success) {
        if (spamData.ip.appears) {
           addToOutput(`  ⚠️  FLAGGED: This IP appears in the spam database!`, 'command-error');
           addToOutput(`  Frequency: ${spamData.ip.frequency}`);
           addToOutput(`  Last Seen: ${spamData.ip.lastseen}`);
           if (spamData.ip.confidence) addToOutput(`  Confidence: ${spamData.ip.confidence}%`);
           if (spamData.ip.delegated) addToOutput(`  Delegated: ${spamData.ip.delegated}`);
           if (spamData.ip.country) addToOutput(`  Country: ${spamData.ip.country}`);
           if (spamData.ip.asn) addToOutput(`  ASN: ${spamData.ip.asn}`);
        } else {
           addToOutput(`  ✅  CLEAN: No recent spam reports found.`);
           addToOutput(`  Frequency: ${spamData.ip.frequency}`);
           addToOutput(`  Appears: ${spamData.ip.appears}`);
        }
      } else {
        addToOutput(`  Could not verify reputation.`);
      }
    } catch (e) {
      addToOutput(`[Reputation Check] Error: ${e.message}`, 'command-error');
    }
    
    addToOutput('----------------------------------------');
    addToOutput('Data provided by ipapi.co, ipwho.is, internetdb.shodan.io, onionoo.torproject.org, and stopforumspam.org');
    addToOutput('----------------------------------------');
    addToOutput(`[External Links]`);
    
    const targetIsIpv4 = /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/.test(target);
    const targetIsIpv6 = target.includes(':');
    const targetIsIp = targetIsIpv4 || targetIsIpv6;

    const links = [];
    
    // Universal (IP & Domain)
    links.push({ name: 'Talos Intelligence', url: `https://talosintelligence.com/reputation_center/lookup?search=${target}` });
    links.push({ name: 'FortiGuard', url: `https://www.fortiguard.com/search?q=${target}&engine=1` });
    links.push({ name: 'Google Safe Browsing', url: `https://transparencyreport.google.com/safe-browsing/search?url=${target}` });
    links.push({ name: 'Sucuri SiteCheck', url: `https://sitecheck.sucuri.net/results/${target}` });
    links.push({ name: 'Spamhaus', url: `https://check.spamhaus.org/listed/?searchterm=${target}` });
    links.push({ name: 'DomainTools', url: `https://whois.domaintools.com/${target}` });
    links.push({ name: 'IBM X-Force', url: `https://exchange.xforce.ibmcloud.com/url/${target}` });
    links.push({ name: 'CRT.sh', url: `https://crt.sh/?q=${target}` });
    links.push({ name: 'VirusTotal', url: `https://www.virustotal.com/gui/search/${target}` });
    links.push({ name: 'AlienVault OTX', url: `https://otx.alienvault.com/indicator/${targetIsIp ? 'ip' : 'domain'}/${target}` });
    links.push({ name: 'IBM X-Force', url: `https://exchange.xforce.ibmcloud.com/ip/${target}` });

    if (targetIsIp) {
        // IP Only
        links.push({ name: 'IPInfo', url: `https://ipinfo.io/${target}` });
        links.push({ name: 'Shodan', url: `https://www.shodan.io/host/${target}` });
        links.push({ name: 'Censys', url: `https://search.censys.io/hosts/${target}` });
        links.push({ name: 'Criminal IP', url: `https://www.criminalip.io/asset/search?query=${target}` });
        links.push({ name: 'AbuseIPDB', url: `https://www.abuseipdb.com/check/${target}` });
        links.push({ name: 'GreyNoise', url: `https://viz.greynoise.io/ip/${target}` });
        links.push({ name: 'Spur', url: `https://spur.us/context/${target}` });
        links.push({ name: 'ip-api', url: `https://ip-api.com/#${target}` });
        links.push({ name: 'ProxyCheck', url: `https://proxycheck.io/v3/${target}` });
        links.push({ name: 'IPQualityScore', url: `https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/${target}` });
        links.push({ name: 'IP2Location', url: `https://www.ip2location.io/${target}` });
    } else {
        // Domain Only
        links.push({ name: 'URLhaus', url: `https://urlhaus.abuse.ch/browse/search/${target}/` });
        links.push({ name: 'Urlscan.io', url: `https://urlscan.io/search/#${target}` });
    }
    
    links.forEach(link => {
        const anchor = `<a href="${link.url}" target="_blank" rel="noopener noreferrer" style="color: inherit; text-decoration: underline;">${link.name}</a>`;
        addToOutput(anchor, '', true);
    });
    terminalWindow.scrollTop = terminalWindow.scrollHeight;
  }

  async function fetchSubdomainsCertSpotter(domain) {
    const response = await fetch(
      `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`
    );
    if (!response.ok) {
      throw new Error(`Cert Spotter HTTP ${response.status}`);
    }
    const data = await response.json();
    return subdomainsFromCertSpotterIssuances(Array.isArray(data) ? data : []);
  }

  function printSubdomainList(sortedSubdomains, sourceLabel) {
    if (sortedSubdomains.length === 0) {
      addToOutput('No subdomains found.');
      return;
    }
    addToOutput(`Found ${sortedSubdomains.length} unique subdomains:`);
    addToOutput('----------------------------------------');
    if (sortedSubdomains.length > 1000) {
      addToOutput(`(Warning: Rendering ${sortedSubdomains.length} items. This may freeze your browser briefly.)`);
    }
    sortedSubdomains.forEach(sub => addToOutput(sub));
    addToOutput('----------------------------------------');
    addToOutput(sourceLabel);
  }

  async function handleSubdomains(args) {
    if (args.length === 0) {
      addToOutput('Usage: subdomains <domain>');
      return;
    }

    const domain = args[0];
    addToOutput(`Searching for subdomains of ${domain} via crt.sh...`);

    try {
      const query = `%.${domain}`;
      const response = await fetch(`https://crt.sh/?q=${encodeURIComponent(query)}&output=json`);
      if (!response.ok) {
        if (response.status >= 500) {
          addToOutput(`crt.sh error (${response.status}); trying Cert Spotter...`, 'command-error');
          const fallback = await fetchSubdomainsCertSpotter(domain);
          printSubdomainList(fallback, 'Data provided by Cert Spotter (crt.sh fallback)');
          terminalWindow.scrollTop = terminalWindow.scrollHeight;
          return;
        }
        addToOutput(`Error fetching subdomains: ${response.status} ${response.statusText}`, 'command-error');
        return;
      }

      const data = await response.json();
      if (!data || data.length === 0) {
        addToOutput(`No subdomains found for ${domain}.`);
        return;
      }

      printSubdomainList(subdomainsFromCrtEntries(data), 'Data provided by crt.sh (Certificate Transparency)');
    } catch (error) {
      addToOutput(`crt.sh failed: ${error.message}`, 'command-error');
      try {
        addToOutput('Trying Cert Spotter...');
        const fallback = await fetchSubdomainsCertSpotter(domain);
        printSubdomainList(fallback, 'Data provided by Cert Spotter (crt.sh fallback)');
      } catch (fallbackError) {
        addToOutput(`Fallback failed: ${fallbackError.message}`, 'command-error');
      }
    }
    terminalWindow.scrollTop = terminalWindow.scrollHeight;
  }

  async function handlePorts(args) {
    if (args.length === 0) {
      addToOutput('Usage: ports <ip_address>');
      return;
    }

    let ip;
    try {
      ip = await resolveTargetToIp(args[0], false);
    } catch (e) {
      addToOutput(`Invalid target: ${e.message}`, 'command-error');
      return;
    }

    addToOutput(`Querying Shodan InternetDB for ${ip}...`);
    addToOutput('----------------------------------------');
    try {
      const data = await fetchInternetDb(ip);
      printInternetDb(data, '[Shodan InternetDB]');
      addToOutput('----------------------------------------');
      addToOutput('Data provided by internetdb.shodan.io');
    } catch (e) {
      addToOutput(`Error: ${e.message}`, 'command-error');
    }
    terminalWindow.scrollTop = terminalWindow.scrollHeight;
  }

  async function handleAsn(args) {
    if (args.length === 0) {
      addToOutput('Usage: asn <ip_address|AS<number>>');
      return;
    }

    const raw = args[0].trim();
    const asnMatch = /^AS?(\d+)$/i.exec(raw);
    addToOutput('----------------------------------------');

    try {
      if (asnMatch) {
        const asn = asnMatch[1];
        addToOutput(`RIPEstat AS overview for AS${asn}...`);
        const response = await fetch(`https://stat.ripe.net/data/as-overview/data.json?resource=AS${asn}`);
        const body = await response.json();
        if (!response.ok || body.status !== 'ok') {
          addToOutput(`Error: ${body.status_message || response.status}`, 'command-error');
          return;
        }
        const data = body.data || {};
        addToOutput(`  ASN: AS${asn}`);
        if (data.holder) addToOutput(`  Holder: ${data.holder}`);
        if (data.block && data.block.resource) addToOutput(`  Block: ${data.block.resource}`);
        if (data.announced) addToOutput(`  Announced: ${data.announced}`);
      } else {
        let ip;
        try {
          ip = await resolveTargetToIp(raw, false);
        } catch (e) {
          addToOutput(`Invalid target: ${e.message}`, 'command-error');
          return;
        }
        addToOutput(`RIPEstat network info for ${ip}...`);
        const response = await fetch(`https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip)}`);
        const body = await response.json();
        if (!response.ok || body.status !== 'ok') {
          addToOutput(`Error: ${body.status_message || response.status}`, 'command-error');
          return;
        }
        const data = body.data || {};
        if (data.asns && data.asns.length) {
          addToOutput(`  ASNs: ${data.asns.join(', ')}`);
        }
        if (data.prefixes && data.prefixes.length) {
          addToOutput('  Prefixes:');
          data.prefixes.forEach(p => {
            addToOutput(`    - ${p.prefix}${p.ip ? ` (${p.ip})` : ''}`);
          });
        }
        if ((!data.asns || !data.asns.length) && (!data.prefixes || !data.prefixes.length)) {
          addToOutput('  No prefix or ASN data returned.');
        }
      }
      addToOutput('----------------------------------------');
      addToOutput('Data provided by stat.ripe.net');
    } catch (e) {
      addToOutput(`Network error: ${e.message}`, 'command-error');
    }
    terminalWindow.scrollTop = terminalWindow.scrollHeight;
  }

  async function handleReverseIp(args) {
    if (args.length === 0) {
      addToOutput('Usage: reverseip <ip_address>');
      return;
    }

    let ip;
    try {
      ip = await resolveTargetToIp(args[0], false);
    } catch (e) {
      addToOutput(`Invalid target: ${e.message}`, 'command-error');
      return;
    }

    addToOutput(`Reverse IP lookup for ${ip}...`);
    try {
      const response = await fetch(`https://api.hackertarget.com/reverseiplookup/?q=${encodeURIComponent(ip)}`);
      const text = await response.text();
      const trimmed = text.trim();
      if (!response.ok) {
        addToOutput(`Error: HTTP ${response.status}`, 'command-error');
        return;
      }
      if (/limit|exceeded|error/i.test(trimmed) && trimmed.length < 200) {
        addToOutput(trimmed, 'command-error');
        addToOutput('(HackerTarget free tier rate limits apply.)');
        return;
      }
      const hosts = trimmed.split('\n').map(l => l.trim()).filter(Boolean);
      addToOutput('----------------------------------------');
      if (hosts.length === 0 || (hosts.length === 1 && hosts[0].toLowerCase() === 'no dns a records')) {
        addToOutput('No hostnames found.');
      } else {
        addToOutput(`Found ${hosts.length} hostname(s):`);
        hosts.forEach(h => addToOutput(h));
      }
      addToOutput('----------------------------------------');
      addToOutput('Data provided by hackertarget.com');
    } catch (e) {
      addToOutput(`Network error: ${e.message}`, 'command-error');
    }
    terminalWindow.scrollTop = terminalWindow.scrollHeight;
  }

  async function handleCerts(args) {
    if (args.length === 0) {
      addToOutput('Usage: certs <domain>');
      return;
    }

    const domain = args[0].replace(/^https?:\/\//, '').split('/')[0];
    addToOutput(`Querying Cert Spotter for ${domain}...`);
    try {
      const response = await fetch(
        `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`
      );
      if (!response.ok) {
        addToOutput(`Error: HTTP ${response.status}`, 'command-error');
        return;
      }
      const issuances = await response.json();
      if (!Array.isArray(issuances) || issuances.length === 0) {
        addToOutput('No issuances found.');
        return;
      }
      const names = subdomainsFromCertSpotterIssuances(issuances);
      addToOutput(`Issuances: ${issuances.length}`);
      addToOutput(`Unique DNS names: ${names.length}`);
      addToOutput('----------------------------------------');
      const show = names.slice(0, 500);
      if (names.length > 500) {
        addToOutput(`(Showing first ${show.length} names.)`);
      }
      show.forEach(n => addToOutput(n));
      addToOutput('----------------------------------------');
      addToOutput('Data provided by api.certspotter.com');
    } catch (e) {
      addToOutput(`Network error: ${e.message}`, 'command-error');
    }
    terminalWindow.scrollTop = terminalWindow.scrollHeight;
  }

  async function handleHeaders(args) {
    if (args.length === 0) {
      addToOutput('Usage: headers <url>');
      return;
    }
    
    let url = args[0];
    // Strip protocol if present for cleaner display, but API handles it either way
    url = url.replace(/^https?:\/\//, '');
    
    addToOutput(`Fetching HTTP headers for ${url}...`);
    
    try {
      const response = await fetch(`https://api.hackertarget.com/httpheaders/?q=${url}`);
      
      if (!response.ok) {
        addToOutput(`Error fetching headers: ${response.status}`, 'command-error');
        return;
      }
      
      const text = await response.text();
      
      if (text.trim() === '') {
        addToOutput('No headers returned. Host might be down or blocking the scanner.', 'command-error');
        return;
      }
      
      addToOutput('----------------------------------------');
      
      // Parse headers for analysis
      const headerMap = {};
      const lines = text.split('\n');
      
      lines.forEach(line => {
          if (line.trim() !== '') {
              addToOutput(line);
              
              const parts = line.split(':');
              if (parts.length > 1) {
                  const key = parts[0].trim().toLowerCase();
                  const value = parts.slice(1).join(':').trim();
                  headerMap[key] = value;
              }
          }
      });
      
      addToOutput('----------------------------------------');
      addToOutput('Security Analysis:');

      // 1. HSTS
      if (headerMap['strict-transport-security']) {
          addToOutput('✅ [HSTS] Enforced');
      } else {
          addToOutput('❌ [HSTS] Missing (Vulnerable to MITM/Downgrade)', 'command-error');
      }

      // 2. Clickjacking
      if (headerMap['x-frame-options'] || headerMap['content-security-policy']?.includes('frame-ancestors')) {
          addToOutput('✅ [Clickjacking] Protected');
      } else {
          addToOutput('❌ [Clickjacking] Missing X-Frame-Options or CSP frame-ancestors', 'command-error');
      }

      // 3. MIME Sniffing
      if (headerMap['x-content-type-options'] === 'nosniff') {
          addToOutput('✅ [MIME Sniffing] Protected (nosniff)');
      } else {
          addToOutput('❌ [MIME Sniffing] Missing X-Content-Type-Options: nosniff', 'command-error');
      }

      // 4. XSS Protection (CSP)
      if (headerMap['content-security-policy']) {
          addToOutput('✅ [XSS] Content-Security-Policy detected');
      } else {
          addToOutput('⚠️ [XSS] Missing Content-Security-Policy', 'command-error');
      }

      // 5. Referrer Policy
      if (headerMap['referrer-policy']) {
          const rp = headerMap['referrer-policy'];
          if (rp.includes('unsafe-url')) {
              addToOutput(`❌ [Referrer] Unsafe policy detected: ${rp}`, 'command-error');
          } else {
              addToOutput(`✅ [Referrer] Policy set: ${rp}`);
          }
      } else {
          addToOutput('⚠️ [Referrer] Missing Referrer-Policy', 'command-error');
      }

      // 6. Permissions Policy
      if (headerMap['permissions-policy'] || headerMap['feature-policy']) {
          addToOutput('✅ [Permissions] Policy detected');
      } else {
          addToOutput('⚠️ [Permissions] Missing Permissions-Policy', 'command-error');
      }

      // 7. Cookie Security
      if (headerMap['set-cookie']) {
          const cookies = headerMap['set-cookie'].toLowerCase();
          const secure = cookies.includes('secure');
          const httpOnly = cookies.includes('httponly');
          const sameSite = cookies.includes('samesite');
          
          if (secure && httpOnly && sameSite) {
              addToOutput('✅ [Cookies] Secure attributes found (Secure, HttpOnly, SameSite)');
          } else {
              let missing = [];
              if (!secure) missing.push('Secure');
              if (!httpOnly) missing.push('HttpOnly');
              if (!sameSite) missing.push('SameSite');
              addToOutput(`⚠️ [Cookies] Missing attributes: ${missing.join(', ')}`, 'command-error');
          }
      }

      // 8. Information Leakage
      let leaks = [];
      if (headerMap['server']) leaks.push(`Server: ${headerMap['server']}`);
      if (headerMap['x-powered-by']) leaks.push(`X-Powered-By: ${headerMap['x-powered-by']}`);
      if (headerMap['x-aspnet-version']) leaks.push(`ASP.NET: ${headerMap['x-aspnet-version']}`);

      if (leaks.length > 0) {
          addToOutput('⚠️ [Info Leak] Technology details exposed:', 'command-error');
          leaks.forEach(leak => addToOutput(`   - ${leak}`, 'command-error'));
      } else {
          addToOutput('✅ [Info Leak] No obvious version headers found');
      }

      addToOutput('----------------------------------------');
      addToOutput('Data provided by hackertarget.com');
      
    } catch (error) {
      addToOutput(`Network error: ${error.message}`, 'command-error');
    }
    terminalWindow.scrollTop = terminalWindow.scrollHeight;
  }

  async function handleCVE(args) {
    if (args.length === 0) {
      addToOutput('Usage: cve <search_term>');
      addToOutput('Example: cve wordpress 5.0');
      return;
    }

    const query = args.join(' ').toLowerCase();
    addToOutput(`Searching NIST NVD for CVEs: "${query}"...`);

    // Search NIST NVD
    try {
      const response = await fetch(`https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(query)}&resultsPerPage=20`);

      if (!response.ok) {
        addToOutput(`Error fetching data: ${response.status} ${response.statusText}`, 'command-error');
        return;
      }

      const data = await response.json();

      if (data.totalResults === 0) {
        addToOutput('No results found.');
        return;
      }

      const displayedCount = data.vulnerabilities.length;
      addToOutput(`Found ${data.totalResults} results (showing ${displayedCount}):`);
      addToOutput('----------------------------------------');

      if (displayedCount > 100) {
          addToOutput(`(Warning: Rendering ${displayedCount} items. This may freeze your browser briefly.)`);
      }

      data.vulnerabilities.forEach(item => {
        const cve = item.cve;
        addToOutput(`[${cve.id}] Status: ${cve.vulnStatus}`);
        if (cve.descriptions && cve.descriptions.length > 0) {
            // Truncate description if too long
            let desc = cve.descriptions[0].value;
            if (desc.length > 200) desc = desc.substring(0, 200) + '...';
            addToOutput(`Description: ${desc}`);
        }
        
        // Check for exploit references
        if (cve.references) {
            const exploits = cve.references.filter(ref => ref.tags && ref.tags.includes('Exploit'));
            if (exploits.length > 0) {
                addToOutput('Exploit Refs:');
                exploits.forEach(ref => addToOutput(`  - ${ref.url}`));
            }
        }
        addToOutput(''); // Spacer
      });

      addToOutput('----------------------------------------');
      addToOutput('Data provided by NIST NVD');

    } catch (error) {
      addToOutput(`Search failed: ${error.message}`, 'command-error');
    }
    terminalWindow.scrollTop = terminalWindow.scrollHeight;
  }

  async function handleMac(args) {
    if (args.length === 0) {
      addToOutput('Usage: mac <mac_address>');
      addToOutput('Example: mac FC:A1:3E:2A:1C:33');
      return;
    }

    const mac = args[0];
    addToOutput(`Looking up vendor for MAC: ${mac}...`);

    try {
      const WORKER = 'https://timsonner-cors.timsonner.workers.dev/';
      const apiUrl = `https://api.maclookup.app/v2/macs/${mac}`;
      const proxies = [
        (url) => WORKER + '?url=' + encodeURIComponent(url),
      ];

      let data = null;
      let fetchError = null;

      for (const getProxyUrl of proxies) {
        try {
          const proxyUrl = getProxyUrl(apiUrl);
          const response = await fetch(proxyUrl);

          if (!response.ok) {
            throw new Error(`HTTP status: ${response.status}`);
          }

          const text = await response.text();
          let parsedData;
          try {
            parsedData = JSON.parse(text);
          } catch (e) {
            continue;
          }

          if (parsedData && typeof parsedData === 'object' && parsedData.hasOwnProperty('found')) {
            data = parsedData;
            break;
          }
        } catch (e) {
          fetchError = e;
        }
      }

      if (!data) {
        addToOutput(`Error fetching data: ${fetchError?.message || 'Unknown error'}`, 'command-error');
        return;
      }

      if (!data.found) {
        addToOutput('Vendor not found.', 'command-error');
        return;
      }

      addToOutput('----------------------------------------');
      addToOutput(`Vendor:  ${data.company}`);
      if (data.address) addToOutput(`Address: ${data.address}`);
      if (data.country) addToOutput(`Country: ${data.country}`);
      addToOutput(`Prefix:  ${data.macPrefix}`);
      addToOutput('----------------------------------------');
      addToOutput('Data provided by maclookup.app (via site CORS proxy)');

    } catch (error) {
      addToOutput(`Lookup failed: ${error.message}`, 'command-error');
      addToOutput('(Note: This feature relies on a public proxy which may be blocked by some networks)', 'command-error');
    }
    terminalWindow.scrollTop = terminalWindow.scrollHeight;
  }

  const rssFeeds = {
    "security-se": { url: "https://security.stackexchange.com/feeds/week", desc: "IT Security Stack Exchange" },
    "cis": { url: "https://www.cisecurity.org/feed/advisories", desc: "CIS Advisories" },
    "securitymagazine": { url: "https://www.securitymagazine.com/rss/15", desc: "Security Magazine" },
    "darkreading": { url: "https://www.darkreading.com/rss.xml", desc: "Dark Reading" },
    "schneier": { url: "https://feeds.feedburner.com/schneier/fulltext", desc: "Schneier on Security" },
    "trailofbits": { url: "https://blog.trailofbits.com/feed/", desc: "Trail of Bits" },
    "malwaretech": { url: "https://www.malwaretech.com/feed/", desc: "MalwareTech" },
    "projectzero": { url: "https://googleprojectzero.blogspot.com/feeds/posts/default", desc: "Project Zero" },
    "krebs": { url: "https://krebsonsecurity.com/feed/", desc: "Krebs on Security" },
    "bleeping": { url: "https://www.bleepingcomputer.com/feed/", desc: "Bleeping Computer" },
    "wired": { url: "https://www.wired.com/feed/category/security/latest/rss", desc: "Wired Security" },
    "ars": { url: "https://arstechnica.com/security/feed/", desc: "Ars Technica Security" },
    "theregister": { url: "https://www.theregister.com/security/headlines.atom", desc: "The Register Security" },
    "cisa": { url: "https://www.cisa.gov/cybersecurity-advisories/all.xml", desc: "CISA Advisories" },
    "thehackernews": { url: "https://feeds.feedburner.com/TheHackersNews", desc: "The Hacker News" },
    "sans": { url: "https://isc.sans.edu/rssfeed.xml", desc: "SANS ISC" },
    "unit42": { url: "https://unit42.paloaltonetworks.com/feed/", desc: "Unit 42" },
    "troyhunt": { url: "https://www.troyhunt.com/rss/", desc: "Troy Hunt" },
    "securityweek": { url: "https://www.securityweek.com/feed/", desc: "SecurityWeek" },
    "helpnetsec": { url: "https://www.helpnetsecurity.com/feed/", desc: "Help Net Security" },
    "msrc": { url: "https://api.msrc.microsoft.com/update-guide/rss", desc: "Microsoft Security" },
    "daemon": { url: "http://www.daemonology.net/blog/index.rss", desc: "Daemonic Dispatches" },
    "techanarchy": { url: "https://techanarchy.net/feed/", desc: "Tech Anarchy" },
    "nixcraft": { url: "http://feeds.cyberciti.biz/Nixcraft-LinuxFreebsdSolarisTipsTricks", desc: "nixCraft" },
    "doublepulsar": { url: "https://doublepulsar.com/feed", desc: "doublepulsar" },
    "blackhills": { url: "https://www.blackhillsinfosec.com/feed/", desc: "Black Hills InfoSec" },
    "dfirreport": { url: "https://thedfirreport.com/feed/", desc: "The DFIR Report" },
    "redcanary": { url: "https://redcanary.com/feed/", desc: "Red Canary" },
    "mandiant": { url: "https://cloudblog.withgoogle.com/topics/threat-intelligence/rss/", desc: "Mandiant (Google)" },
    "trustedsec": { url: "https://trustedsec.com/feed/", desc: "TrustedSec" }
  };

  async function handleNews(args) {

    if (args.length === 0 || args[0] === 'list') {
      addToOutput('Available News Feeds:');
      addToOutput('---------------------');
      Object.keys(rssFeeds).sort().forEach(key => {
        addToOutput(`${key.padEnd(15)} - ${rssFeeds[key].desc}`);
      });
      addToOutput('---------------------');
      addToOutput('Usage: news <feed_name> <number of articles (optional, default 5, max 50)>');
      addToOutput('Example: news thehackernews 10');
      return;
    }

    const feedKey = args[0].toLowerCase();
    const feed = rssFeeds[feedKey];

    // Parse count argument (optional, default 5)
    let count = 5;
    if (args.length > 1) {
      const n = parseInt(args[1], 10);
      if (!isNaN(n) && n > 0 && n <= 50) {
        count = n;
      }
    }

    if (!feed) {
      addToOutput(`Feed '${feedKey}' not found. Type 'news list' for available feeds.`, 'command-error');
      return;
    }

    addToOutput(`Fetching ${feed.desc}...`);

    let str = null;
    let fetchError = null;

    const WORKER = 'https://timsonner-cors.timsonner.workers.dev/';
    const proxies = [
      (url) => WORKER + '?url=' + encodeURIComponent(url),
    ];

    for (const getProxyUrl of proxies) {
      try {
        const proxyUrl = getProxyUrl(feed.url);
        const response = await fetch(proxyUrl);
        
        if (!response.ok) {
          throw new Error(`HTTP status: ${response.status}`);
        }
        
        str = await response.text();
        // If we got here, we have content, so break the loop
        break;
      } catch (e) {
        // console.warn(`Proxy attempt failed: ${e.message}`);
        fetchError = e;
        // Continue to next proxy
      }
    }

    if (!str) {
      addToOutput(`Failed to fetch feed after multiple attempts. Last error: ${fetchError?.message || 'Unknown error'}`, 'command-error');
      return;
    }

    try {
      const parser = new DOMParser();
      const xmlDoc = parser.parseFromString(str, "text/xml");
      // Check for parser errors
      const parserError = xmlDoc.querySelector('parsererror');
      let items = [];
      let feedTitle = feed.desc;
      let parsed = false;
      if (!parserError) {
        // Try RSS <item>
        const rssItems = xmlDoc.querySelectorAll("item");
        if (rssItems.length > 0) {
          const channelTitle = xmlDoc.querySelector("channel > title");
          if (channelTitle) feedTitle = channelTitle.textContent;
          rssItems.forEach(item => {
            items.push({
              title: item.querySelector("title")?.textContent || "No Title",
              link: item.querySelector("link")?.textContent || "#",
              pubDate: item.querySelector("pubDate")?.textContent || ""
            });
          });
          parsed = true;
        } else {
          // Try Atom <entry>
          const atomEntries = xmlDoc.querySelectorAll("entry");
          if (atomEntries.length > 0) {
            const feedTitleElem = xmlDoc.querySelector("feed > title");
            if (feedTitleElem) feedTitle = feedTitleElem.textContent;
            atomEntries.forEach(entry => {
              // Find the correct link (rel="alternate" or no rel)
              const links = entry.querySelectorAll("link");
              let href = "#";
              for (let i = 0; i < links.length; i++) {
                  const rel = links[i].getAttribute("rel");
                  if (!rel || rel === "alternate") {
                      href = links[i].getAttribute("href");
                      break;
                  }
              }
              items.push({
                title: entry.querySelector("title")?.textContent || "No Title",
                link: href,
                pubDate: entry.querySelector("updated")?.textContent || entry.querySelector("published")?.textContent || ""
              });
            });
            parsed = true;
          }
        }
      }
      // Fallback: try to extract <item> blocks manually if XML parse failed
      if (!parsed) {
        // Try to extract <item>...</item> blocks from the raw string
        const itemRegex = /<item>([\s\S]*?)<\/item>/gi;
        let match;
        while ((match = itemRegex.exec(str)) !== null) {
          const itemXml = match[1];
          // Extract <title>, <link>, <pubDate>
          const titleMatch = /<title>([\s\S]*?)<\/title>/i.exec(itemXml);
          const linkMatch = /<link>([\s\S]*?)<\/link>/i.exec(itemXml);
          const pubDateMatch = /<pubDate>([\s\S]*?)<\/pubDate>/i.exec(itemXml);
          items.push({
            title: titleMatch ? titleMatch[1].trim() : "No Title",
            link: linkMatch ? linkMatch[1].trim() : "#",
            pubDate: pubDateMatch ? pubDateMatch[1].trim() : ""
          });
        }
        // Try to extract <title> from <channel>
        const channelTitleMatch = /<channel>[\s\S]*?<title>([\s\S]*?)<\/title>/i.exec(str);
        if (channelTitleMatch) feedTitle = channelTitleMatch[1].trim();
      }
      if (items.length === 0) {
        addToOutput('No items found in feed.', 'command-error');
        return;
      }
      addToOutput(`Latest from ${feedTitle}:`);
      addToOutput('----------------------------------------');
      items.slice(0, count).forEach(item => {
        // Format date
        let dateStr = item.pubDate;
        try {
            const date = new Date(item.pubDate);
            if (!isNaN(date.getTime())) {
                dateStr = date.toISOString().split('T')[0];
            }
        } catch (e) {
            // keep original string if parsing fails
        }
        // Create a clickable link
        const link = `<a href="${item.link}" target="_blank" style="color: inherit; text-decoration: underline;">${item.title}</a>`;
        addToOutput(`* ${link}`, '', true);
        addToOutput(`  ${dateStr}`);
        addToOutput('');
      });
    } catch (error) {
      addToOutput(`Error fetching news: ${error.message}`, 'command-error');
      addToOutput(`Try visiting: ${feed.url}`, 'command-error');
    }
  }

  function handleSubnet(args) {
    if (args.length === 0) {
      addToOutput('Usage: subnet <ip_address>/<cidr>');
      addToOutput('Example: subnet 192.168.1.0/24');
      return;
    }

    const input = args[0];
    const parts = input.split('/');

    if (parts.length !== 2) {
      addToOutput('Invalid format. Please use <ip>/<cidr> (e.g., 10.0.0.1/24)', 'command-error');
      return;
    }

    const ip = parts[0];
    const cidr = parseInt(parts[1], 10);

    const ipRegex = /^(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?).(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?).(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?).(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;

    if (!ipRegex.test(ip)) {
        addToOutput('Invalid IP address format.', 'command-error');
        return;
    }

    if (isNaN(cidr) || cidr < 0 || cidr > 32) {
        addToOutput('Invalid CIDR notation. Must be between 0 and 32.', 'command-error');
        return;
    }

    try {
        const ipParts = ip.split('.').map(Number);

        // Convert to signed 32-bit int
        const ipInt = (ipParts[0] << 24) | (ipParts[1] << 16) | (ipParts[2] << 8) | ipParts[3];

        // Mask for CIDR
        const maskInt = cidr === 0 ? 0 : ~((1 << (32 - cidr)) - 1);

        const networkInt = ipInt & maskInt;
        const broadcastInt = networkInt | ~maskInt;

        const intToIp = (int) => {
            return [
                (int >>> 24) & 255,
                (int >>> 16) & 255,
                (int >>> 8) & 255,
                int & 255
            ].join('.');
        };

        const network = intToIp(networkInt);
        const broadcast = intToIp(broadcastInt);
        const mask = intToIp(maskInt);

        let hostMin = "N/A";
        let hostMax = "N/A";
        let totalHosts = 0;

        if (cidr < 31) {
            hostMin = intToIp(networkInt + 1);
            hostMax = intToIp(broadcastInt - 1);
            totalHosts = Math.pow(2, 32 - cidr) - 2;
        } else if (cidr === 31) {
            hostMin = network;
            hostMax = broadcast;
            totalHosts = 2;
        } else if (cidr === 32) {
            hostMin = network;
            hostMax = network;
            totalHosts = 1;
        }

        addToOutput('----------------------------------------');
        addToOutput(`IP Address:   ${ip}`);
        addToOutput(`Subnet Mask:  ${mask} (/${cidr})`);
        addToOutput(`Network:      ${network}`);
        addToOutput(`Broadcast:    ${broadcast}`);
        addToOutput(`Host Min:     ${hostMin}`);
        addToOutput(`Host Max:     ${hostMax}`);
        addToOutput(`Total Hosts:  ${totalHosts.toLocaleString()}`);
        addToOutput('----------------------------------------');
    } catch (e) {
        addToOutput(`Error calculating subnet: ${e.message}`, 'command-error');
    }
    terminalWindow.scrollTop = terminalWindow.scrollHeight;
  }

  function processEntities(entities, indent = '') {
    entities.forEach(entity => {
      const roles = entity.roles ? entity.roles.join(', ') : 'Entity';
      const handle = entity.handle || '';
      
      // Extract vCard Data
      let name = '', org = '', email = '', phone = '';
      if (entity.vcardArray && entity.vcardArray[1]) {
        const vcard = entity.vcardArray[1];
        vcard.forEach(item => {
          if (item[0] === 'fn') name = item[3];
          if (item[0] === 'org') org = item[3];
          if (item[0] === 'email') email = item[3];
          if (item[0] === 'tel') phone = item[3];
        });
      }
      
      // Only print if we have meaningful data
      if (name || org || email || roles) {
        addToOutput(`${indent}${roles.toUpperCase()}: ${name || org || handle}`);
        if (org && org !== name) addToOutput(`${indent}  Org: ${org}`);
        if (email) addToOutput(`${indent}  Email: ${email}`);
        if (phone) addToOutput(`${indent}  Phone: ${phone}`);
      }
      
      // Recursive for nested entities (like abuse contacts inside registrar)
      if (entity.entities) {
        processEntities(entity.entities, indent + '  ');
      }
    });
  }

  if (document.querySelector('.home') && terminalInput && window.matchMedia('(pointer: fine)').matches) {
    terminalInput.focus({ preventScroll: true });
  }

  document.addEventListener('keydown', function(e) {
    if (isEditableFocusTarget(document.activeElement)) {
      return;
    }
    const slashFocus = e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey;
    const ctrlBacktick = e.ctrlKey && e.key === '`';
    if (slashFocus || ctrlBacktick) {
      e.preventDefault();
      scrollToTerminalAndFocus();
    }
  });
});
