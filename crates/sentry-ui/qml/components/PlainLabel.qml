import QtQuick
import QtQuick.Controls as QQC2

// The label of this application. A QQC2.Label guesses its format from the
// text: a path, command line, host, rule or node name holding a tag (sent by
// a process or a daemon) would be rendered as markup, links and remote
// images included. This one always shows the text as it is. For a control
// that takes no text format (button, menu item, tooltip...), see
// Format.plain().
QQC2.Label {
    textFormat: Text.PlainText
}
