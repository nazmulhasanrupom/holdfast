// ZAP: the automation plan of one job and the settings it is started with. Both are written only from
// the checked values of the job. It follows links and reads what comes back (passive scan). There is no
// active scan, no ajax spider, no script and no import, and the image holds no rules for them.

// Addresses that could do something when they are only opened. They are not followed.
export const RISKY = '(?i)https?://[^/]+/.*(log[-_]?(out|off)|sign[-_]?(out|off)|delete|remove|unsubscribe|cancel|destroy).*';

const literal = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** The plan, as JSON: that is also YAML, and nothing in a value can change its shape. */
export function zapPlan(site, dir) {
  return JSON.stringify({
    env: {
      contexts: [{ name: 'site', urls: [`${site}/`], includePaths: [`${literal(site)}(/.*)?`], excludePaths: [RISKY] }],
      parameters: { failOnError: false, failOnWarning: false, progressToStdout: false },
    },
    jobs: [
      { type: 'passiveScan-config', parameters: { maxAlertsPerRule: 10, scanOnlyInScope: true, maxBodySizeInBytesToScan: 1024 * 1024 } },
      {
        type: 'spider',
        parameters: {
          context: 'site',
          url: `${site}/`,
          maxDuration: 3,
          maxDepth: 4,
          maxChildren: 20,
          threadCount: 1,
          maxParseSizeBytes: 1024 * 1024,
          logoutAvoidance: true,
          processForm: false,
          postForm: false,
          parseComments: false,
          parseGit: false,
          parseSVNEntries: false,
          parseDsStore: false,
          parseRobotsTxt: true,
          parseSitemapXml: true,
        },
      },
      { type: 'passiveScan-wait', parameters: { maxDuration: 2 } },
      { type: 'report', parameters: { template: 'traditional-json', reportDir: dir, reportFile: 'report.json' } },
    ],
  });
}

export function zapArgs(job) {
  const proxy = new URL(job.proxy);
  const config = [
    // Everything goes through the scope proxy.
    'network.connection.httpProxy.enabled=true',
    `network.connection.httpProxy.host=${proxy.hostname}`,
    `network.connection.httpProxy.port=${proxy.port}`,
    // Inside an https tunnel the proxy cannot count requests, so ZAP keeps to the rate itself.
    'network.ratelimit.rules.rule(0).description=holdfast',
    'network.ratelimit.rules.rule(0).enabled=true',
    'network.ratelimit.rules.rule(0).regex=true',
    'network.ratelimit.rules.rule(0).matchStr=.*',
    `network.ratelimit.rules.rule(0).reqsPerSec=${job.rate}`,
    'network.ratelimit.rules.rule(0).groupBy=RULE',
    // The paths of the context are compared without the query. This list sees the whole address.
    'globalexcludeurl.url_list.url(0).description=holdfast',
    'globalexcludeurl.url_list.url(0).enabled=true',
    `globalexcludeurl.url_list.url(0).regex=${RISKY}`,
    'api.disable=true',
    'start.checkForUpdates=false',
    'database.recoverylog=false',
  ];
  return [
    // Small enough to run beside the other tools in the 2 GB of the container.
    '-Xmx512m',
    '-XX:MaxMetaspaceSize=192m',
    '-XX:+UseSerialGC',
    '-XX:+ExitOnOutOfMemoryError',
    '-XX:-UsePerfData',
    '-Djava.awt.headless=true',
    `-Duser.home=${job.dir}`,
    `-Djava.io.tmpdir=${job.dir}`,
    // Java reads names only from this file: no DNS server is asked, and the target has no address here.
    `-Djdk.net.hosts.file=${job.dir}/hosts`,
    '-jar', '/opt/zap/zap.jar',
    '-cmd',
    // Nothing is asked of anyone but the target: no update check, no news.
    '-silent',
    '-installdir', '/opt/zap',
    '-dir', `${job.dir}/zap`,
    ...config.flatMap((entry) => ['-config', entry]),
    '-autorun', `${job.dir}/plan.yaml`,
  ];
}
