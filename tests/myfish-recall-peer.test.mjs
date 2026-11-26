import assert from "node:assert/strict";
import { test } from "node:test";

import { buildRecallBlock } from "../shared/recall-core.mjs";

test("peer recall searches only the explicit peer memory path with no actor header", async () => {
  const calls = [];
  const fetchJSON = async (path, init, options) => {
    const body = typeof init?.body === "string" ? JSON.parse(init.body) : null;
    calls.push({ path, body, options });
    if (path === "/api/v1/search/find") {
      return {
        ok: true,
        result: {
          memories: [
            {
              uri: "viking://user/u1/peers/qq-group-20001/memories/profile.md",
              score: 0.9,
              abstract: "peer profile",
            },
            {
              uri: "viking://user/u1/memories/profile.md",
              score: 0.95,
              abstract: "owner private",
            },
            {
              uri: "viking://user/u1/peers/qq-group-20002/memories/profile.md",
              score: 0.94,
              abstract: "other group",
            },
          ],
        },
      };
    }
    return { ok: false };
  };
  const block = await buildRecallBlock(
    fetchJSON,
    {
      peerId: "",
      recallLimit: 5,
      scoreThreshold: 0,
      minQueryLength: 1,
      recallRewrite: "off",
    },
    "hello",
    { memoryPeerId: "qq-group-20001", actorPeerId: "", sessionId: "s1" },
  );
  assert.ok(block);
  const find = calls.filter(call => call.path === "/api/v1/search/find");
  assert.equal(find.length, 1);
  assert.equal(find[0].body.target_uri, "viking://~/peers/qq-group-20001/memories");
  assert.equal(find[0].options.actorPeerId, "");
  assert.match(String(block), /peer profile/);
  assert.doesNotMatch(String(block), /owner private|other group/);
});
