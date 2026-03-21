document.addEventListener('DOMContentLoaded', () => {
    const scrapeBtn = document.getElementById('scrapeBtn');
    const loader = document.getElementById('loader');
    const resultSection = document.getElementById('resultSection');
    const linkList = document.getElementById('linkList');
    const linkCount = document.getElementById('linkCount');
    const copyBtn = document.getElementById('copyBtn');
    
    let currentLinks = [];

    scrapeBtn.addEventListener('click', async () => {
        // Reset and show loader
        resultSection.classList.add('hidden');
        loader.classList.remove('hidden');
        scrapeBtn.disabled = true;

        try {
            const manualUrl = document.getElementById('manualUrl') ? document.getElementById('manualUrl').value.trim() : '';
            const response = await fetch('/api/scrape', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url: manualUrl })
            });

            if (!response.ok) {
                const errResult = await response.json();
                throw new Error(errResult.error || "Scraping failed");
            }
            
            const data = await response.json();
            currentLinks = data.links || [];
            
            renderLinks(currentLinks);
            
            loader.classList.add('hidden');
            resultSection.classList.remove('hidden');
            
        } catch (error) {
            console.error(error);
            alert("An error occurred during scraping: " + error.message);
            loader.classList.add('hidden');
        } finally {
            scrapeBtn.disabled = false;
        }
    });

    copyBtn.addEventListener('click', () => {
        if (currentLinks.length === 0) return;
        const textToCopy = currentLinks.join('\n');
        navigator.clipboard.writeText(textToCopy).then(() => {
            const originalText = copyBtn.textContent;
            copyBtn.textContent = 'Copied!';
            setTimeout(() => {
                copyBtn.textContent = originalText;
            }, 2000);
        });
    });

    function renderLinks(links) {
        linkList.innerHTML = '';
        linkCount.textContent = links.length;
        
        if (links.length === 0) {
            const li = document.createElement('li');
            li.textContent = "No phishing links found.";
            linkList.appendChild(li);
            return;
        }

        links.forEach(link => {
            const li = document.createElement('li');
            li.textContent = link;
            linkList.appendChild(li);
        });
    }
});
