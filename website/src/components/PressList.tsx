import clsx from 'clsx';
import useBaseUrl from '@docusaurus/useBaseUrl';
import React, {useId} from 'react';
import {getPressArtwork} from '../data/pressArtwork';
import {PRESS_SECTIONS, type PressItem} from '../data/press';
import styles from './PressList.module.css';

function formatDate(value: string): string {
  const [year, month, day] = value.split('-');
  if (!month) {
    return value;
  }
  const date = new Date(Date.UTC(Number(year), Number(month) - 1, Number(day ?? 1)));
  if (Number.isNaN(date.getTime())) {
    return value;
  }
  return new Intl.DateTimeFormat('en-US', {
    year: 'numeric',
    month: 'short',
    ...(day ? {day: 'numeric'} : {}),
    timeZone: 'UTC',
  }).format(date);
}

function Entry({item, section}: {item: PressItem; section: string}): React.ReactElement {
  const titleId = useId();
  const outletId = useId();
  const artwork = getPressArtwork(item);
  const image = useBaseUrl(artwork ? `/img/press/${artwork.file}` : '');
  const recorded = artwork?.kind === 'preview' || /^https:\/\/(?:www\.)?(?:youtube\.com|youtu\.be)\//.test(item.url);
  const action = recorded ? 'Watch' : section === 'talks' ? 'View event' : 'Read article';

  return (
    <li className={styles.item}>
      <a
        className={clsx(styles.card, item.featured && styles.featured)}
        href={item.url}
        target="_blank"
        rel="noopener noreferrer"
        aria-labelledby={`${titleId} ${outletId}`}>
        <div className={clsx(styles.cover, artwork?.kind === 'preview' && styles.preview)}>
          {artwork ? (
            <img className={styles.art} src={image} alt="" loading="lazy" decoding="async" />
          ) : (
            <span className={styles.wordmark} aria-hidden="true">{item.outlet}</span>
          )}
        </div>
        <div className={styles.content}>
          <p className={styles.outlet} id={outletId}>{item.outlet}</p>
          <h3 className={styles.title} id={titleId}>{item.title}</h3>
          <div className={styles.meta}>
            <span>{formatDate(item.date)}</span>
            {item.language ? <span>{item.language}</span> : null}
            {item.location ? <span>{item.location}</span> : null}
          </div>
          <div className={styles.action}>
            {action} <span aria-hidden="true">↗</span>
          </div>
        </div>
      </a>
      {item.author || item.quote || item.summary ? (
        <details className={styles.details}>
          <summary aria-label={`Details for ${item.title}`}>Details</summary>
          {item.author ? <p>{item.author}</p> : null}
          {item.quote ? <blockquote>{item.quote}</blockquote> : null}
          {item.summary ? <p>{item.summary}</p> : null}
        </details>
      ) : null}
    </li>
  );
}

export default function PressList(): React.ReactElement {
  const sections = PRESS_SECTIONS.filter((section) => section.items.length > 0);
  return (
    <div className={styles.gallery}>
      <nav className={styles.jump} aria-label="Press categories">
        {sections.map((section) => (
          <a href={`#${section.id}`} key={section.id}>{section.heading}</a>
        ))}
      </nav>
      {sections.map((section) => (
        <section key={section.id} className={styles.section} aria-labelledby={section.id}>
          <h2 id={section.id}>{section.heading}</h2>
          <p className={styles.blurb}>{section.blurb}</p>
          <ul className={styles.list}>
            {section.items.map((item) => (
              <Entry key={`${item.outlet}-${item.title}`} item={item} section={section.id} />
            ))}
          </ul>
        </section>
      ))}
    </div>
  );
}
