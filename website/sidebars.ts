import type {SidebarsConfig} from '@docusaurus/plugin-content-docs';

/**
 * Ordered by what a new reader needs, not by how the code is organised:
 * get it running, understand why it is different, then reference material.
 */
const sidebars: SidebarsConfig = {
  docs: [
    {
      type: 'category',
      label: 'Start here',
      collapsed: false,
      items: ['getting-started', 'why-docksec', 'evaluation-guide'],
    },
    {
      type: 'category',
      label: 'Understand the output',
      collapsed: false,
      items: ['reading-output', 'exploit-chains', 'fix-mode', 'sbom-check', 'limitations'],
    },
    {
      type: 'category',
      label: 'Case studies',
      link: {type: 'doc', id: 'case-studies/index'},
      items: [
        'case-studies/node-18',
        'case-studies/python-slim',
        'case-studies/nginx-alpine',
        'case-studies/fastapi-template',
        'case-studies/umami',
        'case-studies/gitea',
      ],
    },
    {
      type: 'category',
      label: 'Compare',
      link: {type: 'doc', id: 'comparison/index'},
      items: [
        'comparison/trivy',
        'comparison/snyk',
        'comparison/docker-scout',
        'comparison/grype',
        'comparison/dependabot',
        'comparison/hadolint',
      ],
    },
    {
      type: 'category',
      label: 'Reference',
      items: [
        'cli-reference',
        {
          type: 'category',
          label: 'CI integration',
          link: {type: 'doc', id: 'ci/index'},
          items: ['ci/github-actions', 'ci/jenkins', 'ci/gitlab', 'ci/azure-pipelines', 'ci/pre-commit'],
        },
        'configuration',
        'privacy',
        'examples',
      ],
    },
    {
      type: 'category',
      label: 'Rules',
      link: {type: 'doc', id: 'rules/index'},
      items: [
        'rules/compose-dangerous-capabilities',
        'rules/compose-disabled-security-opt',
        'rules/compose-docker-socket-mount',
        'rules/compose-env-file-secret-risk',
        'rules/compose-host-namespace',
        'rules/compose-host-network',
        'rules/compose-latest-or-untagged-image',
        'rules/compose-missing-healthcheck',
        'rules/compose-no-network-segmentation',
        'rules/compose-no-new-privileges',
        'rules/compose-no-non-root-user',
        'rules/compose-no-resource-limits',
        'rules/compose-plaintext-secret-env',
        'rules/compose-port-bound-all-interfaces',
        'rules/compose-privileged',
        'rules/compose-sensitive-host-mount',
        'rules/compose-writable-root-fs',
        {
          type: 'category',
          label: 'Image signature rules',
          items: ['rules/image-unexpected-signer', 'rules/image-unsigned'],
        },
      ],
    },
    'press',
    'about',
  ],
};

export default sidebars;
