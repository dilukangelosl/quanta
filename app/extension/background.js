// The wallet runs in a full tab rather than a popup: a popup closes when it
// loses focus, which would cut off a signing or device link in progress.
chrome.action.onClicked.addListener(async () => {
  const [tab] = await chrome.runtime.getContexts({ contextTypes: ['TAB'] });
  if (tab && tab.tabId !== -1) await chrome.tabs.update(tab.tabId, { active: true });
  else await chrome.tabs.create({ url: chrome.runtime.getURL('index.html') });
});
