package com.lam.sscanner.ui

import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.navigation.NavHostController
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.lam.sscanner.AppContainer
import com.lam.sscanner.Intake
import com.lam.sscanner.ui.home.HomeScreen
import com.lam.sscanner.ui.installed.AppDetailScreen
import com.lam.sscanner.ui.installed.InstalledScreen
import com.lam.sscanner.ui.link.LinkPickerScreen
import com.lam.sscanner.ui.link.LinkResultScreen
import com.lam.sscanner.ui.report.ReportScreen
import com.lam.sscanner.ui.scan.ScanScreen
import com.lam.sscanner.ui.settings.SettingsScreen
import com.lam.sscanner.ui.theme.LaMTheme
import com.lam.sscanner.ui.theme.ThemePrefs

object Routes {
    const val HOME = "home"
    const val INSTALLED = "installed"
    const val SETTINGS = "settings"
    const val SCAN = "scan/{uri}/{source}"
    const val SCAN_APP = "scanApp/{pkg}"
    const val REPORT = "report/{id}"
    const val LINK_PICK = "linkPick"
    const val LINK_RESULT = "linkResult/{index}"
    const val APP = "app/{pkg}"
    const val CHECKUP = "checkup"

    fun scan(uri: String, source: String) = "scan/${android.net.Uri.encode(uri)}/${android.net.Uri.encode(source)}"
    fun scanApp(pkg: String) = "scanApp/$pkg"
    fun report(id: Long) = "report/$id"
    fun linkResult(i: Int) = "linkResult/$i"
    fun app(pkg: String) = "app/$pkg"
}

/** Opens the link check for shared/pasted text: picker when there are several links. */
fun NavHostController.openLinks(container: AppContainer, text: String) {
    val urls = container.links.extract(text)
    container.linkSession.value = urls
    if (urls.size == 1) navigate(Routes.linkResult(0)) else navigate(Routes.LINK_PICK)
}

@Composable
fun LaMApp(container: AppContainer) {
    val ctx = LocalContext.current
    LaunchedEffect(Unit) { ThemePrefs.load(ctx) }
    LaMTheme {
        val nav = rememberNavController()
        val pending by container.pendingIntake.collectAsState()
        LaunchedEffect(pending) {
            when (val p = pending) {
                is Intake.File -> nav.navigate(Routes.scan(p.uri.toString(), p.source))
                is Intake.Text -> nav.openLinks(container, p.text)
                null -> {}
            }
            container.pendingIntake.value = null
        }
        val entry by nav.currentBackStackEntryAsState()
        val route = entry?.destination?.route
        val top = route in setOf(Routes.HOME, Routes.INSTALLED, Routes.SETTINGS)
        Scaffold(bottomBar = {
            if (top) NavigationBar {
                listOf(Triple(Routes.HOME, "Scan", Icons.Filled.Search), Triple(Routes.INSTALLED, "Installed", Icons.Filled.Apps),
                    Triple(Routes.SETTINGS, "Settings", Icons.Filled.Settings)).forEach { (r, label, icon) ->
                    NavigationBarItem(selected = route == r, onClick = {
                        nav.navigate(r) { popUpTo(Routes.HOME) { saveState = true }; launchSingleTop = true; restoreState = true }
                    }, icon = { Icon(icon, contentDescription = label) }, label = { Text(label) })
                }
            }
        }) { pad ->
            NavHost(nav, startDestination = Routes.HOME, modifier = Modifier.padding(pad)) {
                composable(Routes.HOME) { HomeScreen(container, nav) }
                composable(Routes.INSTALLED) { InstalledScreen(container, nav) }
                composable(Routes.SETTINGS) { SettingsScreen(container) }
                composable(Routes.SCAN, arguments = listOf(navArgument("uri") { type = NavType.StringType }, navArgument("source") { type = NavType.StringType })) { e ->
                    ScanScreen(container, nav, uri = e.arguments?.getString("uri").orEmpty(), source = e.arguments?.getString("source").orEmpty(), pkg = null)
                }
                composable(Routes.SCAN_APP) { e -> ScanScreen(container, nav, uri = null, source = "Installed app", pkg = e.arguments?.getString("pkg")) }
                composable(Routes.REPORT, arguments = listOf(navArgument("id") { type = NavType.LongType })) { e ->
                    ReportScreen(container, nav, e.arguments?.getLong("id") ?: 0L)
                }
                composable(Routes.LINK_PICK) { LinkPickerScreen(container, nav) }
                composable(Routes.LINK_RESULT, arguments = listOf(navArgument("index") { type = NavType.IntType })) { e ->
                    LinkResultScreen(container, nav, e.arguments?.getInt("index") ?: 0)
                }
                composable(Routes.CHECKUP) { com.lam.sscanner.ui.installed.CheckupScreen(container, nav) }
                composable(Routes.APP) { e -> AppDetailScreen(container, nav, e.arguments?.getString("pkg").orEmpty()) }
            }
        }
    }
}
