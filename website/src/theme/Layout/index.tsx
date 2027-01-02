import {useLocation} from '@docusaurus/router';
import useBaseUrl from '@docusaurus/useBaseUrl';
import Layout from '@theme-original/Layout';
import React, {type ComponentProps} from 'react';

export default function LayoutWithSearchLandmark({
  children,
  ...props
}: ComponentProps<typeof Layout>): React.ReactElement {
  const {pathname} = useLocation();
  const searchPath = useBaseUrl('/search');
  // The search plugin uses Layout directly and supplies no main landmark.
  const isSearchPage = pathname === searchPath || pathname === `${searchPath}/`;
  return <Layout {...props}>{isSearchPage ? <main>{children}</main> : children}</Layout>;
}
