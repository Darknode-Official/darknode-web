// Copyright (c) 2026 Darknode-Official. All rights reserved. See LICENSE.
//
// Claude on Darknode's own Anthropic key: the one setting that turns it on or off.
// The most it may cost in one UTC day, in dollars, all users together. 0 = off: the Worker
// refuses it, the assistant's menu drops it, and the prices, FAQ, docs and Terms stop naming it.
// To turn it back on, set a number above 0 (it was 3), then release the Worker and the website.
// A user's own Claude key does not use this.
export const CLAUDE_DAILY_USD = 0;
export const CLAUDE_ON = CLAUDE_DAILY_USD > 0;
