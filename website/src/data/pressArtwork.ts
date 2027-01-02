import type {PressItem} from './press';

// Marks come from the outlets' public sites. A missing mark uses the outlet name.
const OUTLET_MARKS: Partial<Record<string, string>> = {
  'Business Tech Weekly': 'business-tech-weekly.jpg',
  'Ciber Segurança': 'ciber-seguran-a.png',
  'Cloud Native Now': 'cloud-native-now.png',
  CyberMaterial: 'cybermaterial.jpg',
  'elhacker.NET': 'elhacker-net.ico',
  'Exploding Security': 'exploding-security.png',
  HackerNoon: 'hackernoon-mark.png',
  'Help Net Security': 'help-net-security.png',
  'InfoSec Relations': 'infosec-relations.png',
  'ISACA Podcast': 'isaca-podcast.png',
  KitPloit: 'kitploit.png',
  'Linux Today': 'linux-today.png',
  'MLab News': 'mlab-news.png',
  News4Hackers: 'news4hackers.png',
  'OffSeq Radar': 'offseq-radar.png',
  'Open Source For U': 'open-source-for-u.jpg',
  'OWASP Global AppSec EU': 'owasp.svg',
  'OWASP Global AppSec USA': 'owasp.svg',
  'OWASP SnowFROC': 'owasp.svg',
  'QPulse (Quasar CyberTech)': 'qpulse-quasar-cybertech.png',
  ReversingLabs: 'reversinglabs.svg',
  'SC World': 'sc-world.png',
  Secburg: 'secburg.ico',
  SecureWorld: 'secureworld.jpg',
  'Security Bez Tabu': 'security-bez-tabu.png',
  SecurityIT: 'securityit.png',
  SecurityWeek: 'securityweek.jpg',
  'The Cyber Express': 'the-cyber-express.jpg',
  'The Next Gen Tech Insider': 'the-next-gen-tech-insider.png',
  'Undercode News': 'undercode-news.png',
};

// These are the publisher-provided YouTube previews for the linked recordings.
const RECORDING_PREVIEWS: Partial<Record<string, string>> = {
  'https://youtu.be/pPISQ1QPytc': 'elephant-episode.jpg',
  'https://www.youtube.com/watch?v=ier7z8lZRfA': 'cloud-book-video.jpg',
  'https://www.youtube.com/watch?v=q2BnJZt0ZD8': 'threatvectr-video.jpg',
  'https://www.youtube.com/watch?v=8yT5Y28M6oo': 'cloud-security-talk.jpg',
};

export function getPressArtwork(item: PressItem) {
  const preview = RECORDING_PREVIEWS[item.url];
  if (preview) {
    return {kind: 'preview', file: preview};
  }
  const mark = OUTLET_MARKS[item.outlet];
  return mark ? {kind: 'mark', file: mark} : undefined;
}
