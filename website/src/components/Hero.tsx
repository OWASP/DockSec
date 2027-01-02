import Link from '@docusaurus/Link';
import React, {useCallback, useState} from 'react';
import ProjectStats from './ProjectStats';
import styles from './Hero.module.css';

const INSTALL_COMMAND = 'pip install docksec';

/** Facts, not adjectives. Each one is checkable. */
const TRUST_SIGNALS = [
  'OWASP Lab Project',
  'MIT licensed',
  'No API key required',
  'No DockSec usage telemetry',
];

export default function Hero(): React.ReactElement {
  const [copied, setCopied] = useState(false);

  const copyInstall = useCallback(() => {
    // Clipboard access can be refused (insecure origin, permissions policy).
    // Copying is a convenience here, so a failure must not break the page.
    navigator.clipboard
      ?.writeText(INSTALL_COMMAND)
      .then(() => {
        setCopied(true);
        window.setTimeout(() => setCopied(false), 2000);
      })
      .catch(() => {
        /* The command is visible and selectable; nothing more to do. */
      });
  }, []);

  return (
    <header className={styles.hero}>
      <div className={styles.inner}>
        <span className={styles.badge}>An OWASP Foundation Project</span>

        <h1 className={styles.title}>
          3,218 critical and high findings.
          <br />
          <span className={styles.accent}>38 in Fix Now.</span>
        </h1>

        <p className={styles.subtitle}>
          DockSec ranks container findings using severity and predicted
          exploitation likelihood, detects cross-service exploit chains, and tells you
          what to fix first. Scans run locally. Optional AI analysis and some
          scanner or advisory lookups use the network.
        </p>
        <p className={styles.privacy}>
          <Link to="/docs/privacy">See what leaves your machine</Link>
        </p>

        <div className={styles.actions}>
          <Link className="button button--primary button--lg" to="/docs/getting-started">
            Get started
          </Link>
          <Link className="button button--secondary button--lg" to="/docs/why-docksec">
            Why DockSec
          </Link>
        </div>

        <div className={styles.actions}>
          <button
            type="button"
            className={styles.install}
            onClick={copyInstall}
            aria-label={`Copy install command: ${INSTALL_COMMAND}`}>
            <span className={styles.installPrompt} aria-hidden="true">
              $
            </span>
            <code>{INSTALL_COMMAND}</code>
            <span className={styles.copyHint} aria-live="polite">
              {copied ? 'Copied' : 'Click to copy'}
            </span>
          </button>
        </div>

        <ProjectStats />

        <ul className={styles.trustRow}>
          {TRUST_SIGNALS.map((signal) => (
            <li key={signal} className={styles.trustItem}>
              <span aria-hidden="true">✓</span>
              {signal}
            </li>
          ))}
        </ul>
      </div>
    </header>
  );
}
