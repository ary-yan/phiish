document.addEventListener('DOMContentLoaded', function() {
    const urlDisplay = document.getElementById('current-url');
    const scanBtn = document.getElementById('scan-btn');
    const resultsDiv = document.getElementById('results');
    
    const verdictCard = document.getElementById('verdict-card');
    const statusText = document.getElementById('res-status');
    const confidenceText = document.getElementById('res-confidence');
    const categoryText = document.getElementById('res-category');
    const reasonText = document.getElementById('res-reason');
    
    const vtVotes = document.getElementById('vt-votes');
    const urlhausStatus = document.getElementById('urlhaus-status');
    const whoisRegistrar = document.getElementById('whois-registrar');
    const rootDomain = document.getElementById('root-domain');

    let targetUrl = "";

    chrome.tabs.query({active: true, currentWindow: true}, function(tabs) {
        let currentTab = tabs[0];
        targetUrl = currentTab.url;
        urlDisplay.textContent = targetUrl;
    });

    scanBtn.addEventListener('click', async function() {
        if (!targetUrl || targetUrl.startsWith("chrome://")) {
            alert("Security policy prevents scanning internal Chrome pages.");
            return;
        }

        scanBtn.textContent = "ANALYZING...";
        scanBtn.disabled = true;

        try {
            const response = await fetch('http://localhost:8000/api/v1/analyze', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url: targetUrl })
            });

            const data = await response.json();

            resultsDiv.classList.remove('hidden');

            // --- BULLETPROOF COLOR OVERRIDE ---
            if (data.status === "MALICIOUS") {
                verdictCard.className = "card";
                verdictCard.style.cssText = "background-color: #ef4444 !important; border: none; box-shadow: 0 4px 15px rgba(239, 68, 68, 0.5);";
                statusText.textContent = "MALICIOUS";
                statusText.style.cssText = "color: #ffffff !important;";
                confidenceText.style.cssText = "color: #ffffff !important;";
                verdictCard.querySelector('.label').style.cssText = "color: #ffffff !important;";
                
            } else {
                verdictCard.className = "card";
                verdictCard.style.cssText = "background-color: #10b981 !important; border: none; box-shadow: 0 4px 15px rgba(16, 185, 129, 0.5);";
                statusText.textContent = "SECURE";
                statusText.style.cssText = "color: #ffffff !important;";
                confidenceText.style.cssText = "color: #ffffff !important;";
                verdictCard.querySelector('.label').style.cssText = "color: #ffffff !important;";
            }

            // Confidence Math Fix
            const rawProbability = data.confidence_score;
            const absoluteConfidence = data.status === "MALICIOUS" ? rawProbability : (1 - rawProbability);
            confidenceText.textContent = (absoluteConfidence * 100).toFixed(1) + "%";
            
            categoryText.textContent = data.threat_category === "benign" ? "Clean Signature" : data.threat_category;
            reasonText.textContent = data.decision_engine;

            rootDomain.textContent = data.forensics.domain || "N/A";
            whoisRegistrar.textContent = data.forensics.whois_data.registrar || "Unknown/Hidden";

            const vtCount = data.threat_intelligence.virustotal.malicious_votes;
            vtVotes.textContent = `${vtCount} Flags`;
            vtVotes.className = vtCount > 0 ? "value-small text-malicious" : "value-small text-secure";

            const isListed = data.threat_intelligence.urlhaus.listed;
            urlhausStatus.textContent = isListed ? "Blacklisted" : "Clean";
            urlhausStatus.className = isListed ? "value-small text-malicious" : "value-small text-secure";

        } catch (error) {
            console.error("Error connecting to backend:", error);
            alert("Connection Refused. Is the backend API running?");
        } finally {
            scanBtn.textContent = "INITIATE ACTIVE SCAN";
            scanBtn.disabled = false;
        }
    });
});