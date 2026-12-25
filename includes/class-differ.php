<?php
/**
 * Compares an update package (zip) against the installed copy.
 *
 * The package is read in memory with ZipArchive. Nothing is ever extracted from it
 * by this plugin; WordPress itself unpacks it only if the update is allowed.
 */

namespace Patchova;

defined( 'ABSPATH' ) || exit;

/**
 * A set of plugin files: relative path => sha1, plus a way to read one file.
 */
interface Tree {
	/** @return array<string,string> Relative path => sha1, sorted by path. */
	public function hashes(): array;

	/** File contents for scanning, or '' if missing or larger than Differ::MAX_SCAN_BYTES. */
	public function read( string $rel ): string;

	/** The first $bytes bytes of a file, whatever its size ('' if missing). */
	public function head( string $rel, int $bytes ): string;

	/**
	 * A stream of the whole file, for files too big to read at once.
	 *
	 * @return resource|null Null if missing or unreadable. The caller closes it.
	 */
	public function stream( string $rel );

	/** File size in bytes, or 0 if missing. */
	public function size( string $rel ): int;

	/** Top-level folder name (the plugin slug), or '' for a single-file plugin. */
	public function slug(): string;
}

/**
 * The files of an installed plugin.
 */
class Dir_Tree implements Tree {

	private $root;
	private $only;
	private $slug;
	private $hashes = null;

	/**
	 * @param string $root Folder holding the files.
	 * @param string $only If set, the tree holds just this one file (single-file plugins).
	 * @param string $slug Plugin folder name, '' for single-file plugins.
	 */
	public function __construct( string $root, string $only = '', string $slug = '' ) {
		$this->root = rtrim( $root, '/' );
		$this->only = $only;
		$this->slug = $slug;
	}

	public function hashes(): array {
		if ( null !== $this->hashes ) {
			return $this->hashes;
		}
		$map = array();
		if ( '' !== $this->only ) {
			$path = $this->root . '/' . $this->only;
			if ( is_file( $path ) ) {
				$map[ $this->only ] = sha1_file( $path );
			}
		} elseif ( is_dir( $this->root ) ) {
			$it = new \RecursiveIteratorIterator(
				new \RecursiveDirectoryIterator( $this->root, \FilesystemIterator::SKIP_DOTS )
			);
			foreach ( $it as $file ) {
				if ( ! $file->isFile() || $file->isLink() ) {
					continue;
				}
				$rel = substr( $file->getPathname(), strlen( $this->root ) );
				if ( '\\' === DIRECTORY_SEPARATOR ) {
					$rel = str_replace( '\\', '/', $rel ); // Windows. Elsewhere a backslash is part of a file name.
				}
				$map[ ltrim( $rel, '/' ) ] = sha1_file( $file->getPathname() );
			}
		}
		ksort( $map );
		return $this->hashes = $map;
	}

	public function read( string $rel ): string {
		$path = $this->path( $rel );
		if ( '' === $path || filesize( $path ) > Differ::MAX_SCAN_BYTES ) {
			return '';
		}
		return (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file inside the plugins folder.
	}

	public function head( string $rel, int $bytes ): string {
		$path = $this->path( $rel );
		return '' === $path || $bytes <= 0 ? '' : (string) file_get_contents( $path, false, null, 0, $bytes ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Local file inside the plugins folder.
	}

	public function stream( string $rel ) {
		$path = $this->path( $rel );
		$file = '' === $path ? false : fopen( $path, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Read-only, local file inside the plugins folder.
		return $file ? $file : null;
	}

	public function size( string $rel ): int {
		$path = $this->path( $rel );
		return '' === $path ? 0 : (int) filesize( $path );
	}

	public function slug(): string {
		return $this->slug;
	}

	/** Full path of a file in this tree, or '' if it isn't one. */
	private function path( string $rel ): string {
		if ( '' === $rel || ! array_key_exists( $rel, $this->hashes() ) ) {
			return '';
		}
		$path = $this->root . '/' . $rel;
		return is_file( $path ) ? $path : '';
	}
}

/**
 * The files inside a plugin zip, read without extracting it.
 */
class Zip_Tree implements Tree {

	/** @var \ZipArchive|null Null when the package could not be opened at all. */
	private $zip;
	/** @var array<string,int> Relative path => zip index. */
	private $index = array();
	private $slug  = '';
	private $hashes = null;
	/** @var array<string,bool> Relative paths that appear more than once in the zip. */
	private $repeated = array();
	/** @var string[] Problems with the package itself (see problems()). */
	private $problems = array();

	public function __construct( ?\ZipArchive $zip, array $index, string $slug, array $repeated = array(), array $problems = array() ) {
		$this->zip      = $zip;
		$this->index    = $index;
		$this->slug     = $slug;
		$this->repeated = $repeated;
		$this->problems = $problems;
	}

	/**
	 * Why this package can't be reviewed with full confidence (a malformed zip, unusual file
	 * names, files that can't be read). Each one holds the update. Complete once hashes() has run.
	 *
	 * @return string[]
	 */
	public function problems(): array {
		return array_values( array_unique( $this->problems ) );
	}

	/**
	 * Hash each file exactly as WordPress will unpack it: WordPress reads every entry with
	 * getFromIndex(), which returns the size the zip declares, and when a path appears twice
	 * the last copy overwrites the first. Hashing only the declared size also keeps the work
	 * within the MAX_TOTAL_BYTES that open_zip() checked.
	 */
	public function hashes(): array {
		if ( null !== $this->hashes ) {
			return $this->hashes;
		}
		$by_index = $this->zip && method_exists( $this->zip, 'getStreamIndex' ); // PHP 8.2+.
		$map      = array();
		foreach ( $this->index as $rel => $i ) {
			$stat = $this->zip->statIndex( $i );
			if ( ! $by_index && $stat && $stat['size'] <= Differ::READ_AT_ONCE ) {
				// Before PHP 8.2, getStream() opens the zip again for every file, which takes a
				// minute for a plugin with thousands of files. Read smaller files directly instead.
				$data = $this->zip->getFromIndex( $i );
				if ( false === $data ) {
					$this->problems[] = 'Some files in the package can\'t be read, so Patchova could not check them';
					$map[ $rel ]      = 'unreadable:' . $i;
				} else {
					$map[ $rel ] = sha1( $data );
				}
				continue;
			}
			if ( ! $by_index && isset( $this->repeated[ $rel ] ) ) {
				// getStream() opens the first copy of a repeated path, but WordPress installs the
				// last one. Never treat it as unchanged, so the copy that gets installed is scanned.
				$map[ $rel ] = 'repeated:' . $i;
				continue;
			}
			$stream = $by_index ? $this->zip->getStreamIndex( $i ) : $this->zip->getStream( (string) $this->zip->getNameIndex( $i ) );
			if ( ! $stat || ! $stream ) {
				// Never "unchanged", so it is listed and scanned (as far as it can be read).
				$this->problems[] = 'Some files in the package can\'t be read, so Patchova could not check them';
				$map[ $rel ]      = 'unreadable:' . $i;
				continue;
			}
			$ctx = hash_init( 'sha1' );
			hash_update_stream( $ctx, $stream, (int) $stat['size'] );
			fclose( $stream ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- In-memory zip stream.
			$map[ $rel ] = hash_final( $ctx );
		}
		ksort( $map );
		return $this->hashes = $map;
	}

	public function read( string $rel ): string {
		if ( ! isset( $this->index[ $rel ] ) ) {
			return '';
		}
		$stat = $this->zip->statIndex( $this->index[ $rel ] );
		if ( ! $stat || $stat['size'] > Differ::MAX_SCAN_BYTES ) {
			return '';
		}
		return (string) $this->zip->getFromIndex( $this->index[ $rel ] );
	}

	public function head( string $rel, int $bytes ): string {
		if ( ! isset( $this->index[ $rel ] ) || $bytes <= 0 ) {
			return ''; // getFromIndex() reads the whole file for a length of 0.
		}
		return (string) $this->zip->getFromIndex( $this->index[ $rel ], $bytes );
	}

	public function stream( string $rel ) {
		if ( ! isset( $this->index[ $rel ] ) ) {
			return null;
		}
		// Before PHP 8.2 a stream can only be opened by name, which gives the first copy of a
		// repeated path. Repeated paths already hold the update (see open_zip()).
		$i      = $this->index[ $rel ];
		$stream = method_exists( $this->zip, 'getStreamIndex' ) ? $this->zip->getStreamIndex( $i ) : $this->zip->getStream( (string) $this->zip->getNameIndex( $i ) );
		return $stream ? $stream : null;
	}

	public function size( string $rel ): int {
		if ( ! isset( $this->index[ $rel ] ) ) {
			return 0;
		}
		$stat = $this->zip->statIndex( $this->index[ $rel ] );
		return $stat ? (int) $stat['size'] : 0;
	}

	public function slug(): string {
		return $this->slug;
	}

	public function close(): void {
		if ( $this->zip ) {
			$this->zip->close();
			$this->zip = null;
		}
	}
}

class Differ {

	/** Files bigger than this are hashed but not read for scanning. */
	const MAX_SCAN_BYTES = 2097152; // 2 MB.

	/** Before PHP 8.2, files up to this size are read whole to hash them (see Zip_Tree::hashes()). */
	const READ_AT_ONCE = 16777216; // 16 MB.

	/** Zips with more entries than this are not reviewed (and held). */
	const MAX_ENTRIES = 20000;

	/** Zips whose files add up to more than this once unpacked are not reviewed (and held). */
	const MAX_TOTAL_BYTES = 524288000; // 500 MB.

	/**
	 * Open a plugin zip for review, in memory.
	 *
	 * Problems with the package itself never stop the review: they are listed in the tree's
	 * problems() and hold the update. Stopping with an error would let the update install
	 * without a review, and whoever built the package controls those problems.
	 *
	 * @throws \RuntimeException When the PHP zip extension is missing.
	 */
	public static function open_zip( string $zip_path ): Zip_Tree {
		if ( ! class_exists( '\ZipArchive' ) ) {
			throw new \RuntimeException( 'The PHP zip extension is not available.' );
		}

		// WordPress opens update zips with this consistency check, and unpacks any zip that fails it
		// with a different library (PclZip) that can read different file contents than ZipArchive.
		$problems = array();
		$zip      = new \ZipArchive();
		if ( true !== $zip->open( $zip_path, \ZipArchive::CHECKCONS ) ) {
			$zip = new \ZipArchive();
			if ( true !== $zip->open( $zip_path ) ) {
				return new Zip_Tree( null, array(), '', array(), array( 'Patchova could not open the package as a zip file' ) );
			}
			$problems[] = 'The package is a malformed zip file, so WordPress may unpack different files than the ones Patchova checked';
		}

		if ( $zip->numFiles > self::MAX_ENTRIES ) {
			$problems[] = sprintf( 'The package has %d files, too many for Patchova to review', $zip->numFiles );
			return new Zip_Tree( $zip, array(), '', array(), $problems );
		}

		$files    = array();
		$repeated = array();
		$total    = 0;
		for ( $i = 0; $i < $zip->numFiles; $i++ ) {
			$stat = $zip->statIndex( $i );
			if ( ! $stat ) {
				$problems[] = 'Some files in the package can\'t be read, so Patchova could not check them';
				continue;
			}
			$name = (string) $stat['name'];
			// Folder entries and macOS metadata: WordPress skips these too.
			if ( '' === $name || '/' === substr( $name, -1 ) || 0 === strpos( $name, '__MACOSX/' ) ) {
				continue;
			}
			// WordPress skips paths that leave the plugin folder, and writes some unusual paths to a
			// different place than their name suggests. Patchova reads none of them, so hold.
			if ( self::is_unusual_path( $name ) ) {
				$problems[] = 'The package contains unusual file paths, so WordPress may install files that Patchova did not check';
				continue;
			}
			$total += (int) $stat['size'];
			if ( isset( $files[ $name ] ) ) {
				$repeated[ $name ] = true; // WordPress writes both copies; the last one stays.
				$problems[]        = 'The package contains the same file more than once';
			}
			$files[ $name ] = $i;
		}
		if ( $total > self::MAX_TOTAL_BYTES ) {
			$problems[] = 'The package is too large for Patchova to review';
			return new Zip_Tree( $zip, array(), '', array(), $problems );
		}

		// Most plugin zips hold one top-level folder (the slug). Treat paths as relative to it.
		$tops = array();
		foreach ( array_keys( $files ) as $name ) {
			$tops[ false === strpos( $name, '/' ) ? '' : strstr( $name, '/', true ) ] = true;
		}
		$slug  = ( 1 === count( $tops ) && ! isset( $tops[''] ) ) ? (string) key( $tops ) : '';
		$index = array();
		$again = array();
		foreach ( $files as $name => $i ) {
			$rel           = '' === $slug ? $name : substr( $name, strlen( $slug ) + 1 );
			$index[ $rel ] = $i;
			if ( isset( $repeated[ $name ] ) ) {
				$again[ $rel ] = true;
			}
		}

		return new Zip_Tree( $zip, $index, $slug, $again, $problems );
	}

	/**
	 * A zip path that WordPress skips (validate_file() rejects it) or that a file system could
	 * read as a different file than its name: absolute paths, "." or ".." parts, empty parts,
	 * backslashes (a folder separator on Windows, part of the name elsewhere), characters Windows
	 * rejects or strips (":" can also name a hidden stream there), and control characters.
	 */
	public static function is_unusual_path( string $name ): bool {
		if ( 0 !== validate_file( $name ) || preg_match( '/[\x00-\x1f\x7f\\\\:<>"|?*]/', $name ) ) {
			return true;
		}
		foreach ( explode( '/', $name ) as $part ) {
			if ( '' === $part || '.' === $part || '..' === $part || ' ' === substr( $part, -1 ) || '.' === substr( $part, -1 ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Compare two plugin trees.
	 *
	 * @return array{added:string[],modified:string[],removed:string[]}
	 */
	public static function compare( Tree $old_tree, Tree $new_tree ): array {
		$old = $old_tree->hashes();
		$new = $new_tree->hashes();

		$added    = array_keys( array_diff_key( $new, $old ) );
		$removed  = array_keys( array_diff_key( $old, $new ) );
		$modified = array();
		foreach ( array_intersect_key( $new, $old ) as $path => $hash ) {
			if ( $old[ $path ] !== $hash ) {
				$modified[] = $path;
			}
		}

		return array(
			'added'    => $added,
			'modified' => $modified,
			'removed'  => $removed,
		);
	}
}

/**
 * An empty tree, for brand-new installs.
 */
class Empty_Tree implements Tree {
	public function hashes(): array {
		return array();
	}
	public function read( string $rel ): string {
		return '';
	}
	public function head( string $rel, int $bytes ): string {
		return '';
	}
	public function stream( string $rel ) {
		return null;
	}
	public function size( string $rel ): int {
		return 0;
	}
	public function slug(): string {
		return '';
	}
}
