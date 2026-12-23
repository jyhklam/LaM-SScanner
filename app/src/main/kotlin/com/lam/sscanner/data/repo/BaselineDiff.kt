package com.lam.sscanner.data.repo

import com.lam.sscanner.data.db.BaselineEntity
import com.lam.sscanner.platform.InstalledApp

/** Apps that appeared after the baseline was saved: new packages, or ones uninstalled and installed again. */
fun newSinceBaseline(apps: List<InstalledApp>, baseline: List<BaselineEntity>): Set<String> {
    if (baseline.isEmpty()) return emptySet()
    val saved = baseline.associateBy { it.packageName }
    return apps.filter { a -> saved[a.packageName]?.let { a.firstInstall > it.firstInstall } ?: true }.map { it.packageName }.toSet()
}
