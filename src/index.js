/**
 * Classic JSX runtime: compiles JSX to wp.element.createElement so the screen
 * does not depend on the react-jsx-runtime script, which WordPress only added in 6.6.
 * This keeps the admin screen working on every version in "Requires at least" (6.4).
 *
 * @jsxRuntime classic
 * @jsx createElement
 * @jsxFrag Fragment
 */
import {
	createElement,
	Fragment,
	createRoot,
	useEffect,
	useState,
	useCallback,
} from '@wordpress/element';
import apiFetch from '@wordpress/api-fetch';
import { __, _n, sprintf } from '@wordpress/i18n';
import {
	Button,
	Card,
	CardBody,
	CardHeader,
	Notice,
	Spinner,
	Flex,
	FlexItem,
	TextControl,
	ToggleControl,
	CheckboxControl,
} from '@wordpress/components';
import './style.scss';

const boot = window.patchovaBoot || {};

const STATUS = {
	held: { label: __( 'On hold', 'patchova' ), tone: 'high' },
	flagged: {
		label: __( 'Worth a look', 'patchova' ),
		tone: 'medium',
	},
	clean: { label: __( 'Nothing risky', 'patchova' ), tone: 'clean' },
	approved: {
		label: __( 'Approved', 'patchova' ),
		tone: 'approved',
	},
	error: {
		label: __( 'Could not review', 'patchova' ),
		tone: 'muted',
	},
};

const SEVERITY = {
	high: __( 'High risk', 'patchova' ),
	medium: __( 'Worth checking', 'patchova' ),
	low: __( 'For information', 'patchova' ),
};

function Badge( { status } ) {
	const s = STATUS[ status ] || {
		label: __( 'Not reviewed', 'patchova' ),
		tone: 'muted',
	};
	return (
		<span className={ `patchova-badge patchova-${ s.tone }` }>
			{ s.label }
		</span>
	);
}

function setUrl( params ) {
	const url = new URL( window.location.href );
	[ 'review', 'scan', 'view' ].forEach( ( k ) =>
		url.searchParams.delete( k )
	);
	Object.entries( params ).forEach(
		( [ k, v ] ) => v && url.searchParams.set( k, v )
	);
	window.history.replaceState( null, '', url );
}

/* ---------------- Review detail ---------------- */

function OwnershipLine( { info } ) {
	const day = ( ts ) => new Date( ts * 1000 ).toLocaleDateString();
	if ( ! info || ! info.watched ) {
		return (
			<p className="patchova-ownership">
				{ __(
					'Ownership: not watched yet. Changes of owner are checked through the plugin files only.',
					'patchova'
				) }
			</p>
		);
	}
	if ( ! info.listed ) {
		return (
			<p className="patchova-ownership">
				{ sprintf(
					/* translators: %s: date */
					__(
						'Ownership: not on WordPress.org (premium or private), so only the plugin files are checked. Watched since %s.',
						'patchova'
					),
					day( info.first_seen )
				) }
			</p>
		);
	}
	return (
		<p className="patchova-ownership">
			{ sprintf(
				/* translators: 1: date, 2: date */
				__(
					'Ownership watched on WordPress.org since %1$s. Last checked %2$s. Changes before that date can’t be seen.',
					'patchova'
				),
				day( info.first_seen ),
				info.checked ? day( info.checked ) : '—'
			) }
		</p>
	);
}

function ReviewDetail( { review, history, onBack, onChange } ) {
	const [ busy, setBusy ] = useState( false );
	const [ error, setError ] = useState( '' );
	const [ open, setOpen ] = useState( {} );

	const act = async ( action ) => {
		setBusy( true );
		setError( '' );
		try {
			const updated = await apiFetch( {
				path: `/patchova/v1/reviews/${ review.id }/${ action }`,
				method: 'POST',
			} );
			onChange( updated );
		} catch ( e ) {
			setError( e.message );
		}
		setBusy( false );
	};

	const groups = [ 'high', 'medium', 'low' ]
		.map( ( sev ) => [
			sev,
			review.findings.filter(
				( f ) => f.severity === sev && f.rule !== 'owner-and-code'
			),
		] )
		.filter( ( [ , list ] ) => list.length );

	return (
		<div className="patchova-detail">
			<Button variant="link" onClick={ onBack }>
				← { __( 'All updates', 'patchova' ) }
			</Button>

			<h1>
				{ review.name }{ ' ' }
				<span className="patchova-version">
					{ review.mode === 'install'
						? sprintf(
								/* translators: %s: version */
								__( 'new install, version %s', 'patchova' ),
								review.to
						  )
						: `${ review.from } → ${ review.to }` }
				</span>{ ' ' }
				<Badge status={ review.status } />
			</h1>

			<p className="patchova-summary">
				{ [
					sprintf(
						/* translators: %d: number of files */
						_n(
							'%d file added',
							'%d files added',
							review.counts.added,
							'patchova'
						),
						review.counts.added
					),
					sprintf(
						/* translators: %d: number of files */
						_n(
							'%d changed',
							'%d changed',
							review.counts.modified,
							'patchova'
						),
						review.counts.modified
					),
					sprintf(
						/* translators: %d: number of files */
						_n(
							'%d removed',
							'%d removed',
							review.counts.removed,
							'patchova'
						),
						review.counts.removed
					),
				].join( ', ' ) + '.' }
			</p>

			<OwnershipLine info={ history?.[ review.plugin ] } />

			{ review.findings
				.filter( ( f ) => f.rule === 'owner-and-code' )
				.map( ( f, i ) => (
					<Notice
						key={ i }
						status="error"
						isDismissible={ false }
						className="patchova-combo"
					>
						<strong>
							{ __( 'Possible takeover:', 'patchova' ) }
						</strong>{ ' ' }
						{ f.message }
					</Notice>
				) ) }

			{ error && (
				<Notice status="error" isDismissible={ false }>
					{ error }
				</Notice>
			) }
			{ review.status === 'error' && (
				<Notice status="warning" isDismissible={ false }>
					{ review.error }
				</Notice>
			) }
			{ review.status === 'held' && (
				<Notice status="error" isDismissible={ false }>
					{ review.mode === 'install'
						? __(
								'This plugin was not installed. If you trust the file, approve it below and upload it again.',
								'patchova'
						  )
						: __(
								'Nothing has been installed. This update stays on hold, including automatic updates, until you approve it.',
								'patchova'
						  ) }
				</Notice>
			) }
			{ review.status === 'approved' && review.mode === 'install' && (
				<Notice status="info" isDismissible={ false }>
					{ __(
						'Approved. Upload the same zip file again to install it. A different file will be checked again.',
						'patchova'
					) }
				</Notice>
			) }
			{ review.status === 'clean' && (
				<Notice status="success" isDismissible={ false }>
					{ __(
						'No risky changes found. This is not a guarantee, but nothing in this update stood out.',
						'patchova'
					) }
				</Notice>
			) }

			{ groups.map( ( [ sev, list ] ) => (
				<Card
					key={ sev }
					className={ `patchova-group patchova-group-${ sev }` }
				>
					<CardHeader>
						<strong>{ SEVERITY[ sev ] }</strong>{ ' ' }
						<span>({ list.length })</span>
					</CardHeader>
					<CardBody>
						<ul className="patchova-findings">
							{ list.map( ( f, i ) => (
								<li key={ i }>
									<div>{ f.message }</div>
									<div className="patchova-meta">
										{ f.file && <code>{ f.file }</code> }
										{ f.lines?.length > 0 && (
											<span>
												{ ' ' }
												{ __(
													'line',
													'patchova'
												) }{ ' ' }
												{ f.lines.join( ', ' ) }
											</span>
										) }
										{ f.detail && (
											<span className="patchova-detail-tag">
												{ f.detail }
											</span>
										) }
										{ f.file &&
											review.diffs?.[ f.file ] && (
												<Button
													variant="link"
													onClick={ () =>
														setOpen( {
															...open,
															[ `${ sev }-${ i }` ]:
																! open[
																	`${ sev }-${ i }`
																],
														} )
													}
												>
													{ open[ `${ sev }-${ i }` ]
														? __(
																'Hide code',
																'patchova'
														  )
														: __(
																'Show code changes',
																'patchova'
														  ) }
												</Button>
											) }
									</div>
									{ f.file && open[ `${ sev }-${ i }` ] && (
										<div
											className="patchova-diff"
											// Built by wp_text_diff() (escapes file contents), then filtered with wp_kses on the server.
											dangerouslySetInnerHTML={ {
												__html: review.diffs[ f.file ],
											} }
										/>
									) }
								</li>
							) ) }
						</ul>
					</CardBody>
				</Card>
			) ) }

			<Flex justify="flex-start" gap={ 3 } className="patchova-actions">
				{ review.status === 'held' && (
					<>
						<FlexItem>
							<Button
								variant="primary"
								isDestructive
								isBusy={ busy }
								disabled={ busy }
								onClick={ () => act( 'approve' ) }
							>
								{ review.mode === 'install'
									? __(
											'I trust this file, allow it',
											'patchova'
									  )
									: __(
											'I trust this update, allow it',
											'patchova'
									  ) }
							</Button>
						</FlexItem>
						<FlexItem>
							<Button variant="secondary" href={ boot.update }>
								{ __( 'Keep holding', 'patchova' ) }
							</Button>
						</FlexItem>
					</>
				) }
				{ review.mode === 'install' && review.status !== 'held' && (
					<FlexItem>
						<Button variant="primary" href={ boot.upload }>
							{ __( 'Go to plugin upload', 'patchova' ) }
						</Button>
					</FlexItem>
				) }
				{ review.mode !== 'install' &&
					[ 'approved', 'flagged', 'clean' ].includes(
						review.status
					) && (
						<>
							<FlexItem>
								<Button variant="primary" href={ boot.update }>
									{ __( 'Go to updates', 'patchova' ) }
								</Button>
							</FlexItem>
							<FlexItem>
								<Button
									variant="tertiary"
									isBusy={ busy }
									disabled={ busy }
									onClick={ () => act( 'hold' ) }
								>
									{ __( 'Hold this update', 'patchova' ) }
								</Button>
							</FlexItem>
						</>
					) }
			</Flex>
		</div>
	);
}

/* ---------------- Settings ---------------- */

function SettingsPanel( { state, onBack, onSaved } ) {
	const [ form, setForm ] = useState( state.settings );
	const [ busy, setBusy ] = useState( false );
	const [ notice, setNotice ] = useState( null );
	const set = ( key, value ) => setForm( { ...form, [ key ]: value } );
	const toggleTrusted = ( plugin, on ) =>
		set(
			'trusted',
			on
				? [ ...form.trusted, plugin ]
				: form.trusted.filter( ( p ) => p !== plugin )
		);

	const save = async () => {
		setBusy( true );
		setNotice( null );
		try {
			const saved = await apiFetch( {
				path: '/patchova/v1/settings',
				method: 'POST',
				data: form,
			} );
			setForm( saved );
			setNotice( {
				status: 'success',
				text: __( 'Settings saved.', 'patchova' ),
			} );
			onSaved();
		} catch ( e ) {
			setNotice( { status: 'error', text: e.message } );
		}
		setBusy( false );
	};

	return (
		<div className="patchova-settings">
			<Button variant="link" onClick={ onBack }>
				← { __( 'All updates', 'patchova' ) }
			</Button>
			<h1>{ __( 'Settings', 'patchova' ) }</h1>

			{ notice && (
				<Notice
					status={ notice.status }
					onRemove={ () => setNotice( null ) }
				>
					{ notice.text }
				</Notice>
			) }

			<Card>
				<CardHeader>
					<strong>{ __( 'Alerts', 'patchova' ) }</strong>
				</CardHeader>
				<CardBody>
					<ToggleControl
						__nextHasNoMarginBottom
						label={ __(
							'Email me when an update is held or a plugin changes owner',
							'patchova'
						) }
						checked={ !! form.email }
						onChange={ ( v ) => set( 'email', v ) }
					/>
					<TextControl
						__nextHasNoMarginBottom
						__next40pxDefaultSize
						label={ __( 'Send alerts to', 'patchova' ) }
						help={ sprintf(
							/* translators: %s: site admin email */
							__(
								'Separate several addresses with commas. Leave empty to use %s.',
								'patchova'
							),
							state.admin_email
						) }
						value={ form.recipients }
						disabled={ ! form.email }
						onChange={ ( v ) => set( 'recipients', v ) }
					/>
				</CardBody>
			</Card>

			<Card>
				<CardHeader>
					<strong>{ __( 'Ownership checks', 'patchova' ) }</strong>
				</CardHeader>
				<CardBody>
					<ToggleControl
						__nextHasNoMarginBottom
						label={ __(
							'Check plugin owners on WordPress.org once a day',
							'patchova'
						) }
						help={ __(
							'Off by default. When on, sends only the public names (slugs) of your installed plugins to the WordPress.org plugin directory once a day, to warn you when a plugin changes owner. While off, ownership changes are still spotted inside each update, but not between updates.',
							'patchova'
						) }
						checked={ !! form.ownership_check }
						onChange={ ( v ) => set( 'ownership_check', v ) }
					/>
				</CardBody>
			</Card>

			<Card>
				<CardHeader>
					<strong>
						{ __( 'When to hold an update', 'patchova' ) }
					</strong>
				</CardHeader>
				<CardBody>
					<ToggleControl
						__nextHasNoMarginBottom
						label={ __(
							'Also hold updates with changes worth a look',
							'patchova'
						) }
						help={ __(
							'Off: only high-risk updates are held. On: updates that add network calls or similar are held too. Stricter, with more approvals to click.',
							'patchova'
						) }
						checked={ !! form.hold_medium }
						onChange={ ( v ) => set( 'hold_medium', v ) }
					/>
				</CardBody>
			</Card>

			<Card>
				<CardHeader>
					<strong>{ __( 'Trusted plugins', 'patchova' ) }</strong>
				</CardHeader>
				<CardBody>
					<p className="patchova-summary">
						{ __(
							'Risky updates from these plugins are shown but not held. They are still held if the plugin changes owner, because your trust is in the current developer, not whoever buys the plugin next.',
							'patchova'
						) }
					</p>
					{ state.plugins
						.filter(
							( p ) => ! p.plugin.startsWith( 'patchova/' )
						)
						.map( ( p ) => (
							<CheckboxControl
								__nextHasNoMarginBottom
								key={ p.plugin }
								label={ p.name }
								checked={ form.trusted.includes( p.plugin ) }
								onChange={ ( on ) =>
									toggleTrusted( p.plugin, on )
								}
							/>
						) ) }
				</CardBody>
			</Card>

			<div className="patchova-actions">
				<Button
					variant="primary"
					isBusy={ busy }
					disabled={ busy }
					onClick={ save }
				>
					{ __( 'Save settings', 'patchova' ) }
				</Button>
			</div>
		</div>
	);
}

/* ---------------- Overview ---------------- */

function Overview( { state, onOpen, onScan, scanning, onAck, onSettings } ) {
	return (
		<div className="patchova-overview">
			<h1>
				{ __( 'Patchova', 'patchova' ) }
				<Button
					variant="secondary"
					size="compact"
					onClick={ onSettings }
				>
					{ __( 'Settings', 'patchova' ) }
				</Button>
			</h1>
			<p className="patchova-summary">
				{ __(
					'Every plugin update is reviewed before it installs. Risky updates are held until you approve them.',
					'patchova'
				) }
			</p>

			{ state.ownership.map( ( o ) => (
				<Notice
					key={ o.plugin }
					status="warning"
					isDismissible={ false }
				>
					<strong>{ o.name }:</strong>{ ' ' }
					{ o.alerts[ o.alerts.length - 1 ].message }{ ' ' }
					<Button variant="link" onClick={ () => onAck( o.plugin ) }>
						{ __( 'I have checked this', 'patchova' ) }
					</Button>
				</Notice>
			) ) }

			<Card>
				<CardHeader>
					<strong>{ __( 'Available updates', 'patchova' ) }</strong>
				</CardHeader>
				<CardBody>
					{ state.pending.length === 0 ? (
						<p>
							{ __( 'All plugins are up to date.', 'patchova' ) }
						</p>
					) : (
						<table className="widefat striped patchova-table">
							<tbody>
								{ state.pending.map( ( p ) => (
									<tr key={ p.plugin }>
										<td>
											<strong>{ p.name }</strong>
										</td>
										<td>
											{ p.from } → { p.to }
										</td>
										<td>
											<Badge status={ p.status } />
										</td>
										<td className="patchova-right">
											{ p.review_id ? (
												<Button
													variant="secondary"
													onClick={ () =>
														onOpen( p.review_id )
													}
												>
													{ __(
														'View review',
														'patchova'
													) }
												</Button>
											) : (
												<Button
													variant="primary"
													disabled={
														! p.has_package ||
														!! scanning
													}
													isBusy={
														scanning === p.plugin
													}
													onClick={ () =>
														onScan( p.plugin )
													}
												>
													{ p.has_package
														? __(
																'Review changes',
																'patchova'
														  )
														: __(
																'No package yet',
																'patchova'
														  ) }
												</Button>
											) }
										</td>
									</tr>
								) ) }
							</tbody>
						</table>
					) }
				</CardBody>
			</Card>

			{ state.reviews.length > 0 && (
				<Card className="patchova-history">
					<CardHeader>
						<strong>{ __( 'Review history', 'patchova' ) }</strong>
					</CardHeader>
					<CardBody>
						<table className="widefat striped patchova-table">
							<tbody>
								{ state.reviews.map( ( r ) => (
									<tr key={ r.id }>
										<td>
											<strong>{ r.name }</strong>
										</td>
										<td>
											{ r.mode === 'install'
												? sprintf(
														/* translators: %s: version */
														__(
															'new install, %s',
															'patchova'
														),
														r.to
												  )
												: `${ r.from } → ${ r.to }` }
										</td>
										<td>
											<Badge status={ r.status } />
										</td>
										<td>
											{ new Date(
												r.created * 1000
											).toLocaleString() }
										</td>
										<td className="patchova-right">
											<Button
												variant="link"
												onClick={ () => onOpen( r.id ) }
											>
												{ __( 'Open', 'patchova' ) }
											</Button>
										</td>
									</tr>
								) ) }
							</tbody>
						</table>
					</CardBody>
				</Card>
			) }
		</div>
	);
}

/* ---------------- App ---------------- */

function App() {
	const [ state, setState ] = useState( null );
	const [ current, setCurrent ] = useState( boot.review || '' );
	const [ view, setView ] = useState( boot.view || '' );
	const [ scanning, setScanning ] = useState( '' );
	const [ error, setError ] = useState( '' );

	const load = useCallback( async () => {
		try {
			setState( await apiFetch( { path: '/patchova/v1/state' } ) );
		} catch ( e ) {
			setError( e.message );
		}
	}, [] );

	const scan = useCallback(
		async ( plugin ) => {
			setScanning( plugin );
			setError( '' );
			try {
				const review = await apiFetch( {
					path: '/patchova/v1/scan',
					method: 'POST',
					data: { plugin },
				} );
				await load();
				setCurrent( review.id );
				setUrl( { review: review.id } );
			} catch ( e ) {
				setError( e.message );
			}
			setScanning( '' );
		},
		[ load ]
	);

	useEffect( () => {
		load();
		if ( boot.scan ) {
			scan( boot.scan );
		}
	}, [ load, scan ] );

	const open = ( id ) => {
		setCurrent( id );
		setUrl( { review: id } );
	};

	const ack = async ( plugin ) => {
		await apiFetch( {
			path: '/patchova/v1/ownership/ack',
			method: 'POST',
			data: { plugin },
		} );
		load();
	};

	if ( ! state ) {
		return error ? <Notice status="error">{ error }</Notice> : <Spinner />;
	}

	const review = current && state.reviews.find( ( r ) => r.id === current );

	return (
		<>
			{ error && (
				<Notice status="error" onRemove={ () => setError( '' ) }>
					{ error }
				</Notice>
			) }
			{ scanning && ! review && (
				<Notice status="info" isDismissible={ false }>
					<Spinner />{ ' ' }
					{ __(
						'Downloading and reviewing the update. Nothing will be installed.',
						'patchova'
					) }
				</Notice>
			) }
			{ view === 'settings' && (
				<SettingsPanel
					state={ state }
					onBack={ () => {
						setView( '' );
						setUrl( {} );
					} }
					onSaved={ load }
				/>
			) }
			{ view !== 'settings' && review && (
				<ReviewDetail
					review={ review }
					history={ state.history }
					onBack={ () => {
						setCurrent( '' );
						setUrl( {} );
					} }
					onChange={ load }
				/>
			) }
			{ view !== 'settings' && ! review && (
				<Overview
					state={ state }
					onOpen={ open }
					onScan={ scan }
					scanning={ scanning }
					onAck={ ack }
					onSettings={ () => {
						setView( 'settings' );
						setUrl( { view: 'settings' } );
					} }
				/>
			) }
		</>
	);
}

const root = document.getElementById( 'patchova-root' );
if ( root ) {
	createRoot( root ).render( <App /> );
}
