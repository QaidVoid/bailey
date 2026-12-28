# Recipe: Playwright

A browser test runs the code of a page, and often the code of a dependency, with your
authority. In an [environment](/guide/agent-environments) it gets the project and nothing
else, and Chromium keeps the sandbox that it puts around each page.

## Setting it up

```sh
cd ~/projects/shop
bailey env create --profile ai-agent --profile node --profile browser
bailey env enter -- npm install
bailey env enter -- npx playwright test
```

`ai-agent` allows HTTPS to any host, which `npm install` needs. `node` brings the Node
of your version manager. Use `mise` in its place if mise installed it. `browser` brings
the browsers that Playwright downloaded to your home, and the shared memory that Chromium
needs.

If you have not downloaded any browser yet, do it inside. It is then kept in the home of
the environment:

```sh
bailey env enter -- npx playwright install chromium
```

If you have, they are read-only inside. The version that a project needs must be among
them, so run `npx playwright install` outside after you update Playwright.

Puppeteer works the same way. It downloads its browser during `npm install`, unless yours
in `~/.cache/puppeteer` is there.

## Keeping the browser's own sandbox

Playwright turns the sandbox of Chromium off unless it is asked not to. An environment
allows it, so turn it on:

```js
// playwright.config.js
module.exports = {
  use: { launchOptions: { chromiumSandbox: true } },
};
```

`bailey run` and `bailey shell` refuse the user namespace that this sandbox needs. A
browser starts there only without it.

## Testing a server

Start the server and the tests in the same environment, and they reach each other on
`127.0.0.1`. To look at the page in your own browser, publish the port:

```sh
bailey env stop
bailey env update --publish-port 3000
bailey env enter -- npm run dev
```
