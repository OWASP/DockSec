import React from 'react';
import stats from '../../static/project-stats.json';
import styles from './ProjectStats.module.css';

const formatCount = new Intl.NumberFormat('en-US');
const formatDate = new Intl.DateTimeFormat('en-US', {
  dateStyle: 'medium',
  timeStyle: 'short',
  timeZone: 'UTC',
});

export default function ProjectStats(): React.ReactElement {
  return (
    <section aria-label="Project statistics" className={styles.stats}>
      <dl className={styles.grid}>
        <div className={styles.metric}>
          <dt><a href="https://github.com/OWASP/DockSec/stargazers">GitHub stars</a></dt>
          <dd>{formatCount.format(stats.stars)}</dd>
        </div>
        <div className={styles.metric}>
          <dt>Downloads + pulls</dt>
          <dd>{formatCount.format(stats.downloadsAndPulls)}</dd>
        </div>
        <div className={styles.metric}>
          <dt><a href="https://github.com/OWASP/DockSec/graphs/contributors">Contributors</a></dt>
          <dd>{formatCount.format(stats.contributors)}</dd>
        </div>
        <div className={styles.metric}>
          <dt><a href="https://github.com/OWASP/DockSec/issues">Open issues</a></dt>
          <dd>{formatCount.format(stats.openIssues)}</dd>
        </div>
      </dl>
      <p className={styles.sources}>
        <a href="https://clickpy.clickhouse.com/dashboard/docksec">PyPI</a>,{' '}
        <a href="https://hub.docker.com/r/owasp/docksec">Docker Hub</a> and{' '}
        <a href="https://github.com/OWASP/DockSec/pkgs/container/docksec">GHCR</a>
        {' · Updated '}
        <time dateTime={stats.updatedAt}>{formatDate.format(new Date(stats.updatedAt))} UTC</time>
      </p>
    </section>
  );
}
