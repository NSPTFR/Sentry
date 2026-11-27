import QtQuick
import org.kde.kirigami as Kirigami

// Kirigami.SelectableLabel showing its text as it is (see PlainLabel): by
// default it renders markup and opens the links it contains.
Kirigami.SelectableLabel {
    textFormat: TextEdit.PlainText
}
