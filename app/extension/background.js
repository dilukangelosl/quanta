// The wallet runs in a full tab rather than a popup: a popup closes when it
// loses focus, which would cut off a signing or device link in progress.
chrome.action.onClicked.addListener(async () => {
  const url = chrome.runtime.getURL('index.html');
  const [tab] = await chrome.tabs.query({ url });
  if (tab) await chrome.tabs.update(tab.id, { active: true });
  else await chrome.tabs.create({ url });
});
