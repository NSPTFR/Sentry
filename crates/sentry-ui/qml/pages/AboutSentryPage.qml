import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import org.kde.kirigami as Kirigami
import org.sentry.ui

// "About Sentry", from the drawer: version, license and links (for bug
// reports too). Kirigami.AboutPage isn't used: its license sheet logs a
// binding loop, which fails the self-test.
Kirigami.ScrollablePage {
    id: page

    title: qsTr("About Sentry")

    readonly property string version: (Api.call("app.info") || {}).version || ""

    ColumnLayout {
        spacing: Kirigami.Units.largeSpacing

        RowLayout {
            spacing: Kirigami.Units.largeSpacing
            Layout.fillWidth: true

            Kirigami.Icon {
                source: "io.github.nsptfr.sentry-ui"
                fallback: "security-high"
                Layout.preferredWidth: Kirigami.Units.iconSizes.huge
                Layout.preferredHeight: Kirigami.Units.iconSizes.huge
                Layout.alignment: Qt.AlignTop
            }
            ColumnLayout {
                spacing: Kirigami.Units.smallSpacing
                Layout.fillWidth: true

                Kirigami.Heading {
                    text: "Sentry"
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
                Kirigami.Heading {
                    level: 3
                    type: Kirigami.Heading.Type.Secondary
                    text: qsTr("Interactive application firewall for KDE Plasma")
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
                QQC2.Label {
                    text: qsTr("Sentry asks what to do when an application connects to the network, and remembers your answers as rules. It works with Sentry and OpenSnitch daemons.")
                    wrapMode: Text.Wrap
                    Layout.fillWidth: true
                }
            }
        }

        Kirigami.Separator {
            Layout.fillWidth: true
        }

        Kirigami.FormLayout {
            Layout.fillWidth: true

            // Selectable, to paste it into a bug report.
            Kirigami.SelectableLabel {
                Kirigami.FormData.label: qsTr("Version:")
                text: page.version
                Accessible.name: qsTr("Version %1").arg(page.version)
            }
            Kirigami.UrlButton {
                Kirigami.FormData.label: qsTr("Homepage:")
                url: "https://github.com/nsptfr/sentry"
            }
            Kirigami.UrlButton {
                Kirigami.FormData.label: qsTr("Report a bug:")
                url: "https://github.com/nsptfr/sentry/issues"
            }
            Kirigami.UrlButton {
                Kirigami.FormData.label: qsTr("License:")
                text: qsTr("GNU General Public License, version 3 or later")
                url: "https://www.gnu.org/licenses/gpl-3.0.html"
            }
            Kirigami.UrlButton {
                Kirigami.FormData.label: qsTr("Derived from:")
                text: "OpenSnitch"
                url: "https://github.com/evilsocket/opensnitch"
            }
        }
    }
}
