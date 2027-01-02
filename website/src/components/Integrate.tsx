import useDocusaurusContext from '@docusaurus/useDocusaurusContext';
import clsx from 'clsx';
import React, {useState} from 'react';
import styles from './Integrate.module.css';

/**
 * Copy-pasteable CI snippets. Adding a platform means adding one entry here -
 * no layout or state changes required.
 */
const getSnippets = (version: string) => [
  {
    id: 'actions',
    label: 'GitHub Actions',
    code: `- name: Run DockSec
  uses: OWASP/DockSec@v${version}
  with:
    dockerfile: 'Dockerfile'
    scan_only: 'true'
    fail_on: 'high'
    sarif: 'true'

# Exit 1 = gated findings.  Exit 3 = incomplete scan.`,
  },
  {
    id: 'gitlab',
    label: 'GitLab CI',
    code: `docksec:
  image:
    name: ghcr.io/owasp/docksec:${version}
    entrypoint: [""]
  script:
    - docksec Dockerfile --scan-only --fail-on high --output-dir docksec-reports
  artifacts:
    when: always
    paths: [docksec-reports/]`,
  },
  {
    id: 'jenkins',
    label: 'Jenkins',
    code: `stage('Container security') {
  steps {
    sh 'pip install docksec'
    sh 'docksec Dockerfile --scan-only --fail-on high'
  }
}`,
  },
  {
    id: 'precommit',
    label: 'pre-commit',
    code: `repos:
  - repo: https://github.com/OWASP/DockSec
    rev: v${version}
    hooks:
      - id: docksec`,
  },
  {
    id: 'docker',
    label: 'Docker',
    code: `docker run --rm -v "$PWD:/github/workspace" \\
  -e INPUT_DOCKERFILE=Dockerfile \\
  -e INPUT_SCAN_ONLY=true \\
  ghcr.io/owasp/docksec:${version}`,
  },
];

export default function Integrate(): React.ReactElement {
  const {siteConfig} = useDocusaurusContext();
  const snippets = getSnippets(String(siteConfig.customFields?.latestVersion));
  const [active, setActive] = useState(snippets[0].id);
  const current = snippets.find((snippet) => snippet.id === active) ?? snippets[0];

  return (
    <section className="ds-section">
      <div className="ds-container">
        <p className="ds-eyebrow">Adoption</p>
        <h2 className="ds-section-title">Wire it into CI in about a minute</h2>
        <p className="ds-section-lead">
          Run a scan in CI without an AI API key. See the platform guides for scanner setup,
          strict incomplete-scan handling, and publishing reports.
        </p>

        <div className={styles.tabs} role="tablist" aria-label="CI platform">
          {snippets.map((snippet) => (
            <button
              key={snippet.id}
              type="button"
              role="tab"
              id={`tab-${snippet.id}`}
              aria-selected={active === snippet.id}
              aria-controls={`panel-${snippet.id}`}
              className={clsx(styles.tab, active === snippet.id && styles.tabActive)}
              onClick={() => setActive(snippet.id)}>
              {snippet.label}
            </button>
          ))}
        </div>

        <div
          className={styles.panel}
          role="tabpanel"
          id={`panel-${current.id}`}
          aria-labelledby={`tab-${current.id}`}>
          <pre className={styles.code}>{current.code}</pre>
        </div>
      </div>
    </section>
  );
}
