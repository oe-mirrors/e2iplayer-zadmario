#!/bin/sh

#e2iplayer install script - Pike_Bishop from oATV

## Variables ##
SCRIPTVERSION=16.0.6_git-zadmario_fork
STARTDATE="$(date +%a.%d.%b.%Y-%H:%M:%S)"
BOXIP="http://127.0.0.1"
EXTRACT="tar -xvzf"
# Not every Image has nice in /bin (DreamOS: /usr/bin), without nice the commands simply run without it.
NICE="$(command -v nice)"
NICE_ARGS="-n 19"
[ -z "$NICE" ] && NICE_ARGS=""
TARGET_PATH=/usr/lib/enigma2/python/Plugins/Extensions
TMP=/var/volatile/tmp
WORKDIR=/home/root/_workdir # Can be changed as desired, e.g. on HDD to /media/hdd/_workdir or just /media/hdd/dirname_as_desired.
LOGFILE=$WORKDIR/_e2iplayer_install.log

# If an E2iPlayer is already installed it will be backed up, if you don't want this, simply change it to BACKUP=no
BACKUP=no	# parameters yes/no
# Directory where the E2iPlayer Backup is stored (can be changed as desired, e.g. for HDD to E2IPLAYER_BACKUP_DIR=/media/hdd/dirname_as_desired).
E2IPLAYER_BACKUP_DIR=$WORKDIR/e2iplayer_backups


# If it does not exist create the Working Directory (this is where the Log file are stored).
mkdir -p $WORKDIR


# $TMP (/var/volatile/tmp) is a RAM Disk. On Boxes with little RAM (e.g. DM800SE) the Source Package
# does not fit there ("No space left on device"), then use a tmp Directory in the Working Directory.
TMP_NEEDED_KB=100000
TMP_FREE_KB="$(df -Pk $TMP 2> /dev/null | tail -n 1 | awk '{print $4}')"
if [ -z "$TMP_FREE_KB" ] || [ "$TMP_FREE_KB" -lt "$TMP_NEEDED_KB" ] ; then
	TMP=$WORKDIR/tmp
	mkdir -p $TMP
fi


# Enigma2 GUI restart, if OpenWebif is off or needs a login restart it directly (DreamOS uses systemd).
restart_gui() {
	fetch "$BOXIP/web/powerstate?newstate=3" && return
	if [ -d /run/systemd/system ] ; then
		systemctl restart enigma2
	else
		init 4 ; sleep 3 ; init 3
	fi
}


{
# To avoid too many E2iPlayer Backups lying around on the Box with (variable BACKUP=yes), delete older Backups.
# The last Backup created always remains, but the script also creates a new Backup each time it is executed a new
# Backup so you always have two E2iPlayer Backups on the Box and never more.
ls -t $E2IPLAYER_BACKUP_DIR/*[0-9][0-9].tar.gz 2>> /dev/null | tail -n +2 | xargs -r rm -f


# script Name + script Version Output + E2iPlayer Installation Start Message.
echo -e "\nScript-Name/Version -> e2iplayer_install.sh\t  Version_$SCRIPTVERSION\n"
echo -e "\nInstall/Update E2iPlayer ... -> $STARTDATE\n\n"


# Download Tool: curl if it works, otherwise wget (on some Images wget is only the BusyBox Applet with limited HTTPS).
if curl --version > /dev/null 2>&1 ; then
	DOWNLOADER=curl
elif command -v wget > /dev/null 2>&1 ; then
	DOWNLOADER=wget
else
	echo -e "\n... ERROR ...\nNeither curl nor wget found ! \nInstall one of them with Command;\nopkg install curl\nand start again e2iplayer_install.sh.\n\n" >&2
	exit 1
fi
echo -e "Download Tool = $DOWNLOADER\n"

# fetch URL -> writes the Answer to stdout (quiet), fails on HTTP Errors.
fetch() {
	if [ "$DOWNLOADER" = "curl" ] ; then
		curl -fsL "$1"
	else
		wget -q -O - "$1"
	fi
}

# download URL FILE [insecure] -> saves the Download as FILE, fails on HTTP Errors;
# with a third Argument the Server Certificate is not checked.
download() {
	if [ "$DOWNLOADER" = "curl" ] ; then
		curl -fSL --progress-bar ${3:+-k} -o "$2" "$1"
	else
		wget ${3:+--no-check-certificate} -O "$2" "$1"
	fi
}


# If the script was already running but ended with an Error, delete any remains.
$NICE $NICE_ARGS rm -rf $TMP/e2iplayer-* $TMP/python*.gz $TMP/master.* $TMP/iptv-host-xxx* $TMP/opkg-*


# If necessary, install required Plugins/Programmes such as e2iplayer-deps, ppanel, python-pycurl, duktape.
E2IPLAYER_DEPS=enigma2-plugin-extensions-e2iplayer-deps
PPANEL=enigma2-plugin-extensions-ppanel
PY2_PYCURL=python-pycurl
PY3_PYCURL=python3-pycurl
if opkg list | grep -q $PY2_PYCURL ; then
	PYCURL=$PY2_PYCURL && echo -e "PYCURL=$PY2_PYCURL\n"
elif opkg list | grep -q $PY3_PYCURL ; then
	PYCURL=$PY3_PYCURL && echo -e "PYCURL=$PY3_PYCURL\n"
fi
DUKTAPE="$(opkg list | grep -w '^duktape[^\*]' | cut -d ' ' -f 1)"

OPKG_UPDATE=no
for i in $E2IPLAYER_DEPS $PPANEL $PYCURL $DUKTAPE ; do
	if ! opkg list-installed | grep -q $i ; then

		if [ "$OPKG_UPDATE" = "no" ] ; then
			OPKG_UPDATE=yes ; echo -e "\nStart opkg update ...\n"
			opkg update ; echo -e "\n"
		fi

		echo -e "$i missing.\nInstall $i  ...\n"
		opkg install $i 2> /dev/null

		if [ "$?" = "0" ] ; then
			echo -e "\n$i successfully installed.\n\n"
		else
			echo -e "\n... ERROR ...\n$i Install failed !"
			echo -e "Install $i manually with Command;\nopkg install $i\nand/or start again e2iplayer_install.sh.\n\n"
			exit 1
		fi
	fi
done

# Check the Image Distro (e.g: whether OpenATV or OpenPLI) because in OpenPLI when using the E2iPlayer
# there can be a problem with ‘not found OpenSSL’, which can be fixed by installing libcrypto-compat.
DISTROVERSION="$(fetch $BOXIP/web/deviceinfo | grep "\(<\|</\)e2distroversion" \
 | tr -d '\n' | sed "s/.*<e2distroversion>\(.*\)<\/e2distroversion>.*/\\1\n/")"
LIBCRYPTO_COMPAT="$(opkg info libcrypto-compat* | grep "Package:" | grep -v '\(-dbg\|-dev\|-staticdev\)' | awk {'print $NF'})"

# If the Image Distro is an OpenPLI, install the libcrypto-compat Package if required.
if [ "$DISTROVERSION" = "openpli" ] ; then
	if ! opkg list-installed | grep -q "$LIBCRYPTO_COMPAT" ; then
		echo -e "Image Distro = \"$DISTROVERSION\",\n$LIBCRYPTO_COMPAT is missing.\nInstall $LIBCRYPTO_COMPAT ...\n\n"

		if [ "$OPKG_UPDATE" = "yes" ] ; then
			opkg install $LIBCRYPTO_COMPAT
		else
			opkg update && opkg install $LIBCRYPTO_COMPAT
		fi

		if [ "$?" = "0" ] ; then
			echo -e "\n$LIBCRYPTO_COMPAT successfully installed.\n\n"
		else
			echo -e "\n... ERROR ...\n$LIBCRYPTO_COMPAT Install failed !"
			echo -e "Install $LIBCRYPTO_COMPAT manually with Command;\nopkg install $LIBCRYPTO_COMPAT\nand/or start again e2iplayer_install.sh.\n\n"
			exit 1
		fi
	fi
fi


# Set address for E2iPlayer zadmario fork version.
echo "Install/Update -> E2iPlayer zadmario Fork Version."
FILE_ADRESS=https://github.com/oe-mirrors/e2iplayer-zadmario/archive/refs/heads/master.tar.gz

# Download the E2iPlayer Source Package into the Directory (Variable TMP).
echo -e "\n\nDownload E2iPlayer Source Package (*.tar.gz) to;\n$TMP ...\n"
if ! download $FILE_ADRESS $TMP/master.tar.gz ; then
	# Second try without Certificate Check (old Images with outdated CA Certificates).
	rm -f $TMP/master.tar.gz
	if ! download $FILE_ADRESS $TMP/master.tar.gz insecure ; then
		rm -f $TMP/master.tar.gz
		echo -e "\n... ERROR ...\nDownload E2iPlayer Source Package failed ! \nCheck your Internet Connection\nand restart e2iplayer_install.sh.\n\n" >&2
		exit 1
	fi
fi

# Unpack the E2iPlayer Source Package in the Directory (Variable TMP).
echo -e "\nUnpack E2iPlayer Source Package to;\n$TMP ..."
if [ -e $TMP/master.tar.gz ] ; then
	# Only the IPTVPlayer Directory is needed, the rest of the Repository is not unpacked.
	$EXTRACT $TMP/master.tar.gz -C $TMP e2iplayer-zadmario-master/IPTVPlayer > /dev/null

	if [ "$?" != "0" ] ; then
		echo -e "\n... ERROR ...\nUnpack E2iPlayer Source Package failed ! \nrestart e2iplayer_install.sh.\n\n" >&2
		exit 1
	fi
	rm -f $TMP/master.tar.gz
else
	echo -e "\n... ERROR ...\n$TMP/master.tar.gz not found ! \nrestart e2iplayer_install.sh.\n\n" >&2
	exit 1
fi

# Path to the unpacked E2iPlayer Source Package.
EXTRACTED_SOURCE_PATH=$TMP/e2iplayer-zadmario-master/IPTVPlayer

# Check it before the installed E2iPlayer gets deleted, otherwise the Box ends up without E2iPlayer.
if [ ! -f $EXTRACTED_SOURCE_PATH/plugin.py ] ; then
	echo -e "\n... ERROR ...\n$EXTRACTED_SOURCE_PATH is missing or incomplete ! \nThe installed E2iPlayer was not touched.\nrestart e2iplayer_install.sh.\n\n" >&2
	exit 1
fi

IPTVSUBPARSER="$TARGET_PATH/IPTVPlayer/libs/iptvsubparser"
SUBPARSER_BACKUP="$TMP/_subparser.so"
rm -f "$SUBPARSER_BACKUP"
E2IPYCURL="$TARGET_PATH/IPTVPlayer/libs/e2ipycurl"
PYCURL_BACKUP="$TMP/_e2ipycurl.so"
rm -f "$PYCURL_BACKUP"

# Delete an already installed E2iPlayer, If BACKUP=yes is set in line 19, a Backup (*.tar.gz) of the
# already installed E2iPlayer is first created and stored in the Directory (Variable E2IPLAYER_BACKUP_DIR).
if [ -d $TARGET_PATH/IPTVPlayer ] ; then

	if [ "$BACKUP" = "yes" ] ; then
		BACKUP_DATE=$(date +%d.%m.%Y-%H:%M:%S)
		echo -e "\n\nBackup the already installed E2iPlayer in;\n$E2IPLAYER_BACKUP_DIR\nas Package;\ne2iplayer-$BACKUP_DATE.tar.gz ..."
		mkdir -p $E2IPLAYER_BACKUP_DIR
		#$NICE $NICE_ARGS tar cfvzp e2iplayer-$BACKUP_DATE.tar.gz -C $E2IPLAYER_BACKUP_DIR $TARGET_PATH/IPTVPlayer > /dev/null 2>&1
		$NICE $NICE_ARGS tar -czpf $E2IPLAYER_BACKUP_DIR/e2iplayer-$BACKUP_DATE.tar.gz $TARGET_PATH/IPTVPlayer > /dev/null 2>&1

		if [ "$?" != "0" ] ; then
			echo -e "\n... INFORMATION ...\nBackup of the already installed E2iPlayer failed ! \nBut it's not a tragedy.\n"
		fi
	fi

	# keep the native subtitles parser (_subparser.so), it is not part of the source archive
	if [ -e "$IPTVSUBPARSER/_subparser.so" ] ; then
		$NICE $NICE_ARGS cp -f "$IPTVSUBPARSER/_subparser.so" "$SUBPARSER_BACKUP"
	fi
	# the same for the pycurl of the setup (Python 2.7)
	if [ -e "$E2IPYCURL/pycurl.so" ] ; then
		$NICE $NICE_ARGS cp -f "$E2IPYCURL/pycurl.so" "$PYCURL_BACKUP"
	fi

	echo -e "\n\nDelete the already installed E2iPlayer in;\n$TARGET_PATH/IPTVPlayer ..."
	$NICE $NICE_ARGS rm -rf  $TARGET_PATH/IPTVPlayer

	if [ "$?" != "0" ] ; then
		echo -e "\n... INFORMATION ...\nDelete the already installed E2iPlayer failed ! \nHowever, this may not be a tragedy."
		echo -e "The new E2iPlayer is then simply copied over.\n"
	fi
fi

# Copy Directory (Variable TMP)/e2iplayer-*/IPTVPlayer or (Variable EXTRACTED_SOURCE_PATH) recursively into the Directory (Variable TARGET_PATH).
echo -e "\n\nCopy;\n$EXTRACTED_SOURCE_PATH\nto;\n$TARGET_PATH ...\n"
if ! $NICE $NICE_ARGS cp -rf $EXTRACTED_SOURCE_PATH $TARGET_PATH ; then
	echo -e "\n... ERROR ...\nCopy;\n$EXTRACTED_SOURCE_PATH failed ! \n\n"
	exit 1
fi

# restore the native subtitles parser saved above, unless the new E2iPlayer brings its own
if [ -e "$SUBPARSER_BACKUP" -a ! -e "$IPTVSUBPARSER/_subparser.so" ] ; then
	mkdir -p "$IPTVSUBPARSER"
	$NICE $NICE_ARGS cp -f "$SUBPARSER_BACKUP" "$IPTVSUBPARSER/_subparser.so"
fi
if [ -e "$PYCURL_BACKUP" -a ! -e "$E2IPYCURL/pycurl.so" ] ; then
	mkdir -p "$E2IPYCURL"
	$NICE $NICE_ARGS cp -f "$PYCURL_BACKUP" "$E2IPYCURL/pycurl.so"
fi

# Set link duktape, only if duk (duktape binary) exists in /usr/bin and not in the .../IPTVPlayer/bin directory, link it there.
if [ -e /usr/bin/duk -a ! -e $TARGET_PATH/IPTVPlayer/bin/duk ] ; then
	ln -s /usr/bin/duk $TARGET_PATH/IPTVPlayer/bin
fi

# XXX Install.
XXX_TARGETDIR=$TARGET_PATH/IPTVPlayer/hosts
# Reading out the python version, and depending on that, set the download address for the xxx stuff.
# Not every python3 Image has a "python" Link, then use python3.
PYTHON=python
command -v python > /dev/null 2>&1 || PYTHON=python3
PYTHON_VERSION=$($PYTHON -c "import sys; print(sys.version_info.major)")
if [ "$PYTHON_VERSION" = "2" ] ; then
	echo -e "\nFound system using python2."
	XXX_FILE=http://www.krapulax2023.nhely.hu/Python2/hosts/hostXXX.py
	# For python2, rename the existing icon files to XXX*.png (i.e., to XXX in capital letters).
	ICON_PATH=$TARGET_PATH/IPTVPlayer/icons
	mv $ICON_PATH/logos/xxxlogo.png $ICON_PATH/logos/XXXlogo.png ; echo -e "\nrename xxxlogo.png = $?"
	mv $ICON_PATH/PlayerSelector/xxx100.png $ICON_PATH/PlayerSelector/XXX100.png ; echo "rename xxx100.png = $?"
	mv $ICON_PATH/PlayerSelector/xxx120.png $ICON_PATH/PlayerSelector/XXX120.png ; echo "rename xxx120.png = $?"
	mv $ICON_PATH/PlayerSelector/xxx135.png $ICON_PATH/PlayerSelector/XXX135.png ; echo -e "rename xxx135.png = $?\n"
elif [ "$PYTHON_VERSION" = "3" ] ; then
	echo -e "\nFound system using python3.\n"
	XXX_FILE=http://www.krapulax2023.nhely.hu/Python3/hostxxx.py
fi

echo -e "\nDownload xxx (+18 addon host) to;\n$XXX_TARGETDIR ...\n"
if ! download $XXX_FILE "$XXX_TARGETDIR/$(basename $XXX_FILE)" insecure ; then
	echo -e "\n... ERROR ...\nDownload xxx (+18 addon host) failed ! \nCheck your Internet connection\nand restart e2iplayer_install.sh.\n"
else
	echo -e "\nxxx (+18 addon host) successfully installed ! ! ! \n"
fi


# E2iPlayer Installation/Update success Message.
ENDDATE="$(date +%a.%d.%b.%Y-%H:%M:%S)"
echo -e "\nE2iPlayer installed/updated successfully. -> $ENDDATE\n"


# Delete the remains.
echo -e "\nDelete remains (*.tar.gz and Directory e2iplayer-* and more) ...\n"
$NICE $NICE_ARGS rm -rf $TMP/e2iplayer-* $TMP/python*.gz $TMP/master.* $TMP/iptv-host-xxx* $TMP/opkg-* "$SUBPARSER_BACKUP" "$PYCURL_BACKUP"
rmdir $WORKDIR/tmp 2> /dev/null


# Enigma2 GUI restart, yes or no ?, it's your decision (if there are currently no timer recordings running the answer would be yes).
while true; do
	read -p "$(echo -e "\nWould you like to restart the Enigma2 GUI? y/n (Default = yes) ?")" -n 1 yn < /dev/tty
	case $yn in
		[yY]* )	echo -e "\n\nEnigma2 GUI restart is executed ...\n"
				restart_gui
				echo -e "\n" && break ;;
		[nN]* ) echo -e "\n" && break ;;
			* ) if [ -z "$yn" ] ; then
					echo -e "\n\nEnigma2 GUI restart is executed ...\n"
					restart_gui
					echo -e "\n" && break
				fi
				echo -e "\n\nPlease answer with y for (yes) or n for (no).\n" ;;
	esac
done
} 2>&1 | tee $LOGFILE

exit
#