package sk.rgogola.ssokit

import androidx.core.content.FileProvider

/** Vlastná trieda, aby sa provider nebil s FileProviderom hostiteľskej appky. */
class SsoFileProvider : FileProvider()
